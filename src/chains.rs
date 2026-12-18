//! A collection of providers for different chains.

use std::{str::FromStr, time::Duration};

use alloy::{
    primitives::{Address, ChainId, map::HashMap},
    providers::{DynProvider, Provider, ProviderBuilder},
    rpc::client::{BuiltInConnectionString, ClientBuilder},
};
use tracing::{info, warn};
use url::Url;

use alloy::{
    primitives::{U64, U256},
    rpc::types::state::{AccountOverride, StateOverridesBuilder},
};

use crate::{
    asset::AssetInfoServiceHandle,
    config::{FeeConfig, L1Fee, RelayConfig, SimMode, TransactionServiceConfig},
    constants::DEFAULT_POLL_INTERVAL,
    error::RelayError,
    estimation::gas_schedule::{GasSchedule, GasScheduleHandle},
    interop::SettlementError,
    liquidity::{
        LiquidityTracker, RebalanceService,
        bridge::{BinanceBridge, Bridge, SimpleBridge},
    },
    metrics::TraceLayer,
    signers::DynSigner,
    storage::RelayStorage,
    transactions::{
        InteropService, InteropServiceHandle, TransactionService, TransactionServiceHandle,
    },
    transport::{
        ChainIdLayer, RETRY_LAYER, SequencerLayer, TimeoutLayer, create_transport,
        delegate::{EthSendRawDelegateLayer, MulticastService},
    },
    types::{AssetDescriptor, AssetUid, Assets, Erc20Slots, FeeEstimationContext, PartialIntent},
};

/// A single supported chain.
#[derive(Debug, Clone)]
pub struct Chain {
    /// Provider for the chain.
    provider: DynProvider,
    /// Handle to the transaction service.
    transactions: TransactionServiceHandle,
    /// The chain.
    chain: alloy_chains::Chain,
    /// The symbol of the native asset.
    native_symbol: Option<String>,
    /// The supported assets on the chain.
    assets: Assets,
    /// The simulation mode this chain supports
    sim_mode: SimMode,
    /// The fee settings for this particular chain
    fees: FeeConfig,
    /// The active signers for this chain.
    signers: Vec<DynSigner>,
    /// The settler address for this chain (if any).
    settler_address: Option<Address>,
    /// ERC20 balance storage slots
    erc20_slots: Erc20Slots,
    /// Gas costs measured from the chain, refreshed in the background.
    gas_schedule: GasScheduleHandle,
}

impl Chain {
    /// Returns the provider used to interact with this chain.
    pub const fn provider(&self) -> &DynProvider {
        &self.provider
    }

    /// Returns the chain id
    pub const fn id(&self) -> ChainId {
        self.chain.id()
    }

    /// Returns the [`alloy_chains::Chain`]
    pub const fn chain(&self) -> &alloy_chains::Chain {
        &self.chain
    }

    /// Returns the native symbol of the chain.
    pub fn native_symbol(&self) -> Option<&str> {
        self.native_symbol.as_deref()
    }

    /// Returns the assets on the chain.
    pub const fn assets(&self) -> &Assets {
        &self.assets
    }

    /// Whether this chain charges the OP Stack L1 fee, per [`FeeConfig::l1_fee`].
    pub const fn is_optimism(&self) -> bool {
        match self.fees.l1_fee {
            L1Fee::Auto => self.chain.is_optimism(),
            l1_fee => matches!(l1_fee, L1Fee::Optimism),
        }
    }

    /// Whether this chain charges the Arbitrum L1 fee, per [`FeeConfig::l1_fee`].
    pub const fn is_arbitrum(&self) -> bool {
        match self.fees.l1_fee {
            L1Fee::Auto => self.chain.is_arbitrum(),
            l1_fee => matches!(l1_fee, L1Fee::Arbitrum),
        }
    }

    /// Returns access to the [`TransactionService`] via its handle.
    pub const fn transactions(&self) -> &TransactionServiceHandle {
        &self.transactions
    }

    /// Returns the simulation mode [`SimMode`] that should be used when simulating calls.
    pub const fn sim_mode(&self) -> SimMode {
        self.sim_mode
    }

    /// Returns the [`FeeConfig`] for this chain.
    pub const fn fee_config(&self) -> &FeeConfig {
        &self.fees
    }

    /// Returns an iterator over the signer addresses used by this chain.
    pub fn signer_addresses(&self) -> impl Iterator<Item = Address> {
        self.signers.iter().map(|s| s.address())
    }

    /// Returns how many signers are configured for this chain.
    pub fn signers_count(&self) -> usize {
        self.signers.len()
    }

    /// Returns the settler address for this chain (if any).
    pub const fn settler_address(&self) -> Option<Address> {
        self.settler_address
    }

    /// Returns the ERC20 slots for this chain.
    pub fn erc20_slots(&self) -> &Erc20Slots {
        &self.erc20_slots
    }

    /// Returns the chain's latest measured [`GasSchedule`].
    pub fn gas_schedule(&self) -> GasSchedule {
        self.gas_schedule.get()
    }

    /// Builds state overrides for intent simulation.
    ///
    /// This function constructs the necessary state overrides for simulating an intent,
    /// including:
    /// - Mock signer balance
    /// - EOA key storage slots
    /// - EIP-7702 delegation code
    /// - Fee token balance overrides
    pub async fn build_simulation_overrides(
        &self,
        intent: &PartialIntent,
        context: &FeeEstimationContext,
        mock_from: Address,
        fee_token_balance: U256,
    ) -> Result<StateOverridesBuilder, RelayError> {
        // Add 1 wei worth of the fee token to ensure the user always has enough to pass the call
        // simulation
        let new_fee_token_balance = fee_token_balance.saturating_add(U256::from(1));

        // mocking key storage for the eoa, and the balance for the mock signer
        let mut overrides = StateOverridesBuilder::with_capacity(2)
            // simulateV1Logs requires it, so the function can only be called under a testing
            // environment
            .append(mock_from, AccountOverride::default().with_balance(U256::MAX))
            .append(
                context.fee_payer,
                AccountOverride::default()
                    // If the fee token is the native token, override the fee payer's balance
                    .with_balance_opt(context.fee_token.is_zero().then_some(new_fee_token_balance)),
            )
            .extend(context.state_overrides.clone());

        // Set 7702 delegation designator for EOA if stored auth exists
        if let Some(auth_addr) = context.stored_auth_address() {
            overrides = overrides.with_7702_delegation_designator(intent.eoa, auth_addr);
        }

        // Set 7702 delegation for additional authorization if present
        if let Some((addr, auth)) = &context.additional_authorization {
            overrides = overrides.with_7702_delegation_designator(*addr, *auth.address());
        }

        // If the fee token is an ERC20, we do a balance override, merging it with the client
        // supplied balance override if necessary.
        if !context.fee_token.is_zero() {
            overrides = overrides.extend(
                context
                    .balance_overrides
                    .clone()
                    .modify_token(context.fee_token, |balance| {
                        balance.add_balance(context.fee_payer, new_fee_token_balance);
                    })
                    .into_state_overrides(self.provider(), self.erc20_slots())
                    .await?,
            );
        }

        Ok(overrides)
    }
}

/// A collection of providers for different chains.
#[derive(Clone)]
pub struct Chains {
    /// The providers for each chain.
    chains: HashMap<ChainId, Chain>,
    /// Handle to the interop service.
    interop: Option<InteropServiceHandle>,
}

impl Chains {
    /// Creates a new instance of [`Chains`].
    pub async fn new(
        tx_signers: Vec<DynSigner>,
        storage: RelayStorage,
        config: &RelayConfig,
        asset_info: AssetInfoServiceHandle,
    ) -> eyre::Result<Self> {
        let chains = HashMap::from_iter(
            futures_util::future::try_join_all(config.chains.iter().map(async |(chain, desc)| {
                // Enforce WebSocket endpoints since we need to subscribe to logs in the interop
                // service
                if config.interop.is_some()
                    && !desc.endpoint.as_str().starts_with("ws://")
                    && !desc.endpoint.as_str().starts_with("wss://")
                {
                    eyre::bail!(
                        "All endpoints must use WebSocket (ws:// or wss://). Got: {}",
                        desc.endpoint
                    );
                }

                // Only take as many signers as we need for this chain
                let chain_signers =
                    tx_signers.iter().take(desc.signers.num_signers).cloned().collect::<Vec<_>>();

                if chain_signers.is_empty() {
                    eyre::bail!("No signers configured for chain {chain}");
                }

                if desc.fees.l1_fee == L1Fee::Auto && chain.named().is_none() {
                    warn!(
                        "Chain {chain} is unknown to alloy-chains, so quotes include no L1 fee. \
                         Set fees.l1_fee if it is a rollup that charges one."
                    );
                }

                info!(
                    "Using [{}] signers for chain {chain}: {:?}",
                    desc.signers.num_signers,
                    chain_signers.iter().map(|s| s.address()).collect::<Vec<_>>()
                );

                let provider = try_build_provider(
                    chain.id(),
                    &desc.endpoint,
                    desc.sequencer.as_ref(),
                    desc.eth_send_raw_delegates.clone(),
                    Duration::from_secs(desc.rpc_timeout_secs),
                )
                .await?;
                let erc20_slots = Erc20Slots::new(provider.clone(), &desc.assets).await?;
                let gas_schedule = GasScheduleHandle::start(provider.clone(), chain.id()).await;
                let (service, handle) = TransactionService::new(
                    provider.clone(),
                    desc.flashblocks.as_ref(),
                    chain_signers.clone(),
                    storage.clone(),
                    TransactionServiceConfig {
                        send_raw_transaction_sync: desc.send_raw_transaction_sync,
                        min_watch_window: Duration::from_millis(
                            desc.min_watch_window_ms.unwrap_or_default(),
                        ),
                        ..config.transactions.clone()
                    },
                    config.funder,
                    desc.fees.clone(),
                    asset_info.clone(),
                )
                .await?;
                tokio::spawn(service);

                eyre::Ok((
                    chain.id(),
                    Chain {
                        provider,
                        transactions: handle,
                        chain: *chain,
                        native_symbol: desc.native_symbol.clone(),
                        assets: desc.assets.clone(),
                        sim_mode: desc.sim_mode,
                        fees: desc.fees.clone(),
                        signers: chain_signers,
                        settler_address: desc.settler_address,
                        erc20_slots,
                        gas_schedule,
                    },
                ))
            }))
            .await?,
        );

        let providers_with_chain: HashMap<_, _> =
            chains.iter().map(|(chain_id, chain)| (*chain_id, chain.provider.clone())).collect();
        let tx_handles: HashMap<ChainId, TransactionServiceHandle> = chains
            .iter()
            .map(|(chain_id, chain)| (*chain_id, chain.transactions.clone()))
            .collect();

        let liquidity_tracker =
            LiquidityTracker::new(providers_with_chain.clone(), config.funder, storage.clone());

        if let Some(rebalance_config) = &config.rebalance_service {
            let funder_owner = DynSigner::from_raw(&rebalance_config.funder_owner_key).await?;

            let mut bridges: Vec<Box<dyn Bridge>> = Vec::new();

            if let Some(binance) = &rebalance_config.binance {
                bridges.push(Box::new(
                    BinanceBridge::new(
                        providers_with_chain.clone(),
                        tx_handles.clone(),
                        binance.clone(),
                        chains
                            .iter()
                            .flat_map(|(chain_id, chain)| {
                                chain
                                    .assets
                                    .interop_iter()
                                    .map(|(_, desc)| ((*chain_id, desc.address), desc.clone()))
                            })
                            .collect(),
                        storage.clone(),
                        config.funder,
                        funder_owner.clone(),
                    )
                    .await?,
                ));
            }

            if let Some(simple) = &rebalance_config.simple {
                warn!("Enabling SimpleBridge. Should not be used in production!");

                bridges.push(Box::new(
                    SimpleBridge::new(
                        providers_with_chain.clone(),
                        tx_handles.clone(),
                        simple.clone(),
                        config.funder,
                        storage.clone(),
                        funder_owner.clone(),
                    )
                    .await?,
                ));
            }

            let service = RebalanceService::new(
                chains
                    .iter()
                    .flat_map(|(chain_id, chain)| {
                        chain
                            .assets
                            .interop_iter()
                            .map(|(asset_uid, desc)| (*chain_id, asset_uid.clone(), desc.clone()))
                    })
                    .collect(),
                liquidity_tracker.clone(),
                bridges,
                rebalance_config.thresholds.clone(),
            );
            tokio::spawn(service.into_future().await?);
        }

        // Create and spawn the interop service if configured
        let interop = if let Some(interop_config) = &config.interop {
            let (interop_service, interop_handle) =
                InteropService::new(tx_handles, liquidity_tracker.clone(), interop_config.clone())
                    .await?;

            tokio::spawn(interop_service);
            Some(interop_handle)
        } else {
            None
        };

        asset_info.populate_fee_tokens(&chains).await;

        Ok(Self { chains, interop })
    }

    /// Get the number of chains.
    pub fn len(&self) -> usize {
        self.chains.len()
    }

    /// Check whether there are any chains or not.
    pub fn is_empty(&self) -> bool {
        self.chains.is_empty()
    }

    /// Get the [`Chain`] object for a given chain ID.
    pub fn get(&self, chain_id: ChainId) -> Option<Chain> {
        self.chains.get(&chain_id).cloned()
    }

    /// Get the [`Chain`] object for a given chain ID.
    ///
    /// Returns a [`RelayError::UnsupportedChain`] if no chain with the id is found.
    pub fn ensure_chain(&self, chain_id: ChainId) -> Result<Chain, RelayError> {
        self.get(chain_id).ok_or(RelayError::UnsupportedChain(chain_id))
    }

    /// Returns an iterator over all installed [`Chain`]s.
    pub fn chains_iter(&self) -> impl Iterator<Item = &Chain> {
        self.chains.values()
    }

    /// Get an iterator over the supported chain IDs.
    pub fn chain_ids_iter(&self) -> impl Iterator<Item = &ChainId> {
        self.chains.keys()
    }

    /// Returns the total amount of signers across all configured chains.
    pub fn total_signers(&self) -> usize {
        self.chains_iter().map(|c| c.signers_count()).sum()
    }

    /// Get the [`AssetDescriptor`] for an asset on a chain, if it exists.
    pub fn asset(
        &self,
        chain_id: ChainId,
        address: Address,
    ) -> Option<(&AssetUid, &AssetDescriptor)> {
        self.chains.get(&chain_id).and_then(|chain| chain.assets.find_by_address(address))
    }

    /// Get the [`AssetDescriptor`] for a fee token on a chain, if it exists.
    pub fn fee_token(
        &self,
        chain_id: ChainId,
        fee_token: Address,
    ) -> Option<(&AssetUid, &AssetDescriptor)> {
        self.asset(chain_id, fee_token).filter(|(_, desc)| desc.fee_token)
    }

    /// Get the fee tokens for a chain.
    pub fn fee_tokens(&self, chain_id: ChainId) -> Option<Vec<(AssetUid, AssetDescriptor)>> {
        self.get(chain_id).map(|chain| chain.assets.fee_tokens())
    }

    /// Get the [`AssetDescriptor`] for a relayable token on a chain, if it exists.
    pub fn interop_asset(
        &self,
        chain_id: ChainId,
        asset: Address,
    ) -> Option<(&AssetUid, &AssetDescriptor)> {
        self.asset(chain_id, asset).filter(|(_, desc)| desc.interop)
    }

    /// Get the tokens relayable across chains.
    pub fn interop_tokens(&self, chain_id: ChainId) -> Option<Vec<(AssetUid, AssetDescriptor)>> {
        self.get(chain_id).map(|chain| chain.assets.interop_tokens())
    }

    /// Get the native token for a chain, if defined.
    pub fn native_token(&self, chain_id: ChainId) -> Option<(&AssetUid, &AssetDescriptor)> {
        self.chains.get(&chain_id).and_then(|chain| chain.assets.native())
    }

    /// Canonical native-currency symbol for a chain.
    ///
    /// Used by interop routing to keep economically-distinct native gas tokens from
    /// being treated as fungible across chains: Polygon's native gas is POL, not ETH,
    /// so POL must never be sourced or settled as ETH cross-chain. Polygon mainnet
    /// (137) and Amoy testnet (80002) are POL; every other supported chain
    /// (Base/Rise/Ethereum + their testnets) is ETH.
    ///
    /// NOTE: extend this table before adding any chain whose native gas token is
    /// neither ETH nor POL (e.g. BNB, AVAX) — an unlisted non-ETH chain would default
    /// to "ETH" and could be cross-mapped incorrectly.
    fn native_currency_symbol(chain_id: ChainId) -> &'static str {
        match chain_id {
            137 | 80002 => "POL",
            _ => "ETH",
        }
    }

    /// Maps an asset on `src_chain_id` to an equivalent asset on `dst_chain_id`.
    ///
    /// Returns `None` if there is no equivalent asset, or if the equivalent asset is not enabled
    /// for interop.
    pub fn map_interop_asset(
        &self,
        src_chain_id: ChainId,
        dst_chain_id: ChainId,
        asset: Address,
    ) -> Option<&AssetDescriptor> {
        let (asset_uid, _) = self.interop_asset(src_chain_id, asset)?;
        let dst_desc = self
            .chains
            .get(&dst_chain_id)
            .and_then(|dst_chain| dst_chain.assets.get(asset_uid).filter(|desc| desc.interop))?;

        // POL != ETH guard: never treat a native gas token as interop-fungible across
        // chains whose native currencies differ (e.g. Polygon POL vs ETH), even if the
        // config assigns them the same asset uid. Prevents sourcing/settling POL as ETH.
        if (asset == Address::ZERO || dst_desc.address == Address::ZERO)
            && Self::native_currency_symbol(src_chain_id)
                != Self::native_currency_symbol(dst_chain_id)
        {
            return None;
        }

        Some(dst_desc)
    }

    /// Maps an asset on `chain_id` to equivalent assets on other chains.
    ///
    /// Returns an empty iterator if there are no equivalent assets, or if the equivalent assets are
    /// not enabled for interop.
    pub fn map_interop_assets_per_chain(
        &self,
        chain_id: ChainId,
        asset: Address,
    ) -> impl Iterator<Item = (ChainId, &AssetDescriptor)> {
        let asset_uid = self.interop_asset(chain_id, asset).map(|(uid, _)| uid);
        let src_native = Self::native_currency_symbol(chain_id);

        self.chains_iter().filter_map(move |chain| {
            let asset_uid = asset_uid.as_ref()?;
            let desc = chain.assets().get(asset_uid).filter(|desc| desc.interop)?;

            // POL != ETH guard (see `map_interop_asset`): skip a native gas token whose
            // native currency differs from the source chain's.
            if (asset == Address::ZERO || desc.address == Address::ZERO)
                && src_native != Self::native_currency_symbol(chain.id())
            {
                return None;
            }

            Some((chain.id(), desc))
        })
    }

    /// Get the interop service handle.
    pub fn interop(&self) -> Option<&InteropServiceHandle> {
        self.interop.as_ref()
    }

    /// Get the settler address for a chain.
    ///
    /// Returns an error if the chain is not supported or if the chain has no settler address
    /// configured.
    pub fn settler_address(&self, chain_id: ChainId) -> Result<Address, SettlementError> {
        let chain_obj = self.get(chain_id).ok_or(SettlementError::UnsupportedChain(chain_id))?;

        chain_obj.settler_address().ok_or_else(|| SettlementError::MissingSettlerAddress(chain_id))
    }
}

impl std::fmt::Debug for Chains {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chains")
            .field("providers", &self.chains.keys())
            .field("interop", &self.interop)
            .finish()
    }
}

/// Build a standalone provider for LayerZero interop state reads
/// (`is_message_available`), independent of a chain's primary (websocket) provider.
///
/// Wiring a separate read transport means on-chain verification reads survive a
/// websocket outage of the primary provider — the ws socket and this read transport
/// fail independently. Intended for an `http(s)://` endpoint; no sequencer or
/// send-raw-delegate layers, since it is read-only.
pub(crate) async fn build_read_provider(
    chain_id: ChainId,
    endpoint: &Url,
) -> eyre::Result<DynProvider> {
    try_build_provider(chain_id, endpoint, None, Vec::new(), Duration::from_secs(30)).await
}

async fn try_build_provider(
    chain_id: ChainId,
    endpoint: &Url,
    sequencer_endpoint: Option<&Url>,
    eth_send_raw_delegates: Vec<Url>,
    rpc_timeout: Duration,
) -> eyre::Result<DynProvider> {
    let (transport, is_local) = create_transport(endpoint).await?;

    // `ChainIdLayer` answers eth_chainId from config from here on, so ask the endpoint once.
    let remote_chain_id: U64 = ClientBuilder::default()
        .layer(RETRY_LAYER.clone())
        .transport(transport.clone(), is_local)
        .request_noparams("eth_chainId")
        .await?;
    eyre::ensure!(
        remote_chain_id == U64::from(chain_id),
        "endpoint for chain {chain_id} serves chain {remote_chain_id}"
    );

    let builder = ClientBuilder::default()
        .layer(ChainIdLayer::new(chain_id))
        .layer(TraceLayer::new(chain_id))
        .layer(TimeoutLayer::new(rpc_timeout, chain_id))
        .layer(RETRY_LAYER.clone());

    let client = if let Some(sequencer_url) = sequencer_endpoint {
        let sequencer =
            BuiltInConnectionString::from_str(sequencer_url.as_str())?.connect_boxed().await?;

        info!("Configured sequencer forwarding for chain {chain_id}");

        builder.layer(SequencerLayer::new(sequencer)).transport(transport, is_local)
    } else if !eth_send_raw_delegates.is_empty() {
        let mut delegates = Vec::with_capacity(eth_send_raw_delegates.len());
        for delegate in eth_send_raw_delegates.iter() {
            let delegate =
                BuiltInConnectionString::from_str(delegate.as_str())?.connect_boxed().await?;
            delegates.push(delegate);
        }
        info!(
            "Configured eth_sendRawTransaction forwarding for chain {chain_id}: {eth_send_raw_delegates:?}"
        );

        builder
            .layer(EthSendRawDelegateLayer::new(MulticastService::new(delegates)))
            .transport(transport, is_local)
    } else {
        builder.transport(transport, is_local)
    };

    eyre::Ok(
        ProviderBuilder::new()
            .connect_client(client.with_poll_interval(DEFAULT_POLL_INTERVAL))
            .erased(),
    )
}
