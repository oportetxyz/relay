//! # Ithaca Relay RPC
//!
//! Implementations of a custom `relay_` namespace.

use crate::{
    asset::AssetInfoServiceHandle,
    constants::{ESCROW_SALT_LENGTH, P256_GAS_BUFFER},
    error::{IntentError, StorageError},
    estimation::fees::approx_intrinsic_cost,
    provider::ProviderExt,
    rpc::ExtraFeeInfo,
    signers::Eip712PayLoadSigner,
    storage::BundleHistoryEntry,
    transactions::{RelayTransactionKind, interop::InteropBundle},
    types::{
        Account, Asset, AssetDeficit, AssetDiffResponse, AssetDiffs, AssetMetadataWithPrice,
        AssetPrice, AssetType, Call, ChainAssetDiffs, DelegationStatus, Escrow, FundSource,
        FundingIntentContext, GasEstimate, Health, IERC20, IEscrow, IntentKey, IntentKind, Intents,
        Key, MULTICHAIN_NONCE_PREFIX, MerkleLeafInfo,
        OrchestratorContract::{self, IntentExecuted},
        QuotaSubject, Quotes, SignedCall, SignedCalls, SourcedAsset, SponsoredCost,
        SponsorshipQuotaParameters, SponsorshipQuotaResponse, Transfer, VersionedContracts,
        expected_sponsored_cost,
        rpc::{
            AddFaucetFundsParameters, AddFaucetFundsResponse, AddressOrNative, Asset7811,
            AssetFilterItem, CallHistoryCapabilities, CallHistoryEntry, CallHistoryTransaction,
            CallKey, CallReceipt, CallStatusCode, ChainCapabilities, ChainFeeToken, ChainFees,
            ExecutePreCallsParameters, ExecutePreCallsResponse, GetAssetsParameters,
            GetAssetsResponse, GetAuthorizationParameters, GetAuthorizationResponse,
            GetCallsHistoryParameters, GetCallsHistoryResponse, Meta, PreCallContext,
            PrepareCallsCapabilities, PrepareCallsContext, PrepareUpgradeAccountResponse,
            RelayCapabilities, RequiredAsset, SendPreparedCallsCapabilities, SortDirection,
            UpgradeAccountContext, UpgradeAccountDigests, ValidSignatureProof,
        },
    },
    version::RELAY_SHORT_VERSION,
};
use alloy::{
    consensus::{Transaction, TxEip1559, TxEip7702},
    eips::{eip1559::Eip1559Estimation, eip7702::SignedAuthorization},
    primitives::{
        Address, B256, BlockNumber, Bytes, ChainId, TxKind, U64, U256,
        aliases::{B192, U192},
        bytes,
        map::HashSet,
    },
    providers::{DynProvider, Provider, utils::EIP1559_FEE_ESTIMATION_PAST_BLOCKS},
    rlp::Encodable,
    rpc::types::{Authorization, TransactionRequest},
    sol_types::{SolCall, SolValue},
};
use alloy_chains::NamedChain;
use chrono::{DateTime, TimeDelta, Utc};
use futures::{StreamExt, future::join_all, stream::FuturesOrdered};
use futures_util::{TryStreamExt, future::try_join_all, join, stream::FuturesUnordered};
use itertools::Itertools;
use jsonrpsee::{
    core::{RpcResult, async_trait},
    proc_macros::rpc,
    server::Extensions,
};
use opentelemetry::trace::SpanKind;
use schnellru::{ByLength, LruMap};
use std::{
    cmp,
    collections::HashMap,
    hash::Hash,
    sync::{Arc, Mutex},
    time::SystemTime,
};
use tokio::try_join;
use tracing::{Instrument, Level, debug, error, info, instrument, span, warn};

use crate::{
    auth::{TokenWallets, VerifiedAgent, VerifiedSub},
    chains::{Chain, Chains},
    config::{FeePayerConfig, QuoteConfig},
    error::{AuthError, KeysError, QuoteError, RelayError},
    price::PriceOracle,
    rpc::{EthCallParameters, is_read_allowed},
    signers::DynSigner,
    sponsorship::SponsorshipEvaluator,
    storage::{RelayStorage, StorageApi},
    transactions::{RelayTransaction, TransactionStatus},
    types::{
        ChainSponsorshipConfig, CreatableAccount, FeeEstimationContext, Intent, KeyWith712Signer,
        Orchestrator, PartialIntent, Quote, QuoteRole, Signature, SignedQuotes, SponsorshipConfig,
        rpc::{
            AuthorizeKey, AuthorizeKeyResponse, BundleId, CallsStatus, CallsStatusCapabilities,
            GetKeysParameters, GetKeysResponse, PrepareCallsParameters, PrepareCallsResponse,
            PrepareCallsResponseCapabilities, PrepareUpgradeAccountParameters,
            SendPreparedCallsParameters, SendPreparedCallsResponse, UpgradeAccountParameters,
            VerifySignatureParameters, VerifySignatureResponse, metadata_entries,
        },
    },
};

/// How long a sent transaction's sponsorship hold lasts if its settlement never comes.
const SENT_SPONSORSHIP_HOLD: TimeDelta = TimeDelta::hours(1);

/// How long a quote's sponsorship hold outlives the quote. The quote's TTL is what ends a send:
/// a request that passed that check must still find its hold, however little of the TTL was
/// left and whatever the database's clock says.
const SPONSORSHIP_HOLD_MARGIN: TimeDelta = TimeDelta::seconds(5);

/// Ithaca `relay_` RPC namespace.
#[rpc(server, client, namespace = "wallet")]
pub trait RelayApi {
    /// Checks the health of the relay and returns its version.
    #[method(name = "health", aliases = ["health"])]
    async fn health(&self) -> RpcResult<Health>;

    /// Liveness check - returns "ok" if relay process is running.
    ///
    /// Aliased bare, like `health`: the GET proxy at spawn.rs maps `/live` to the method
    /// name `live`, which the `wallet` namespace would otherwise only expose as
    /// `wallet_live`, so the path answered -32601 instead of running the check.
    #[method(name = "live", aliases = ["live"])]
    async fn live(&self) -> RpcResult<String>;

    /// Readiness check - returns "ok" if relay can serve traffic (mainnet RPCs & DB healthy).
    #[method(name = "ready", aliases = ["ready"])]
    async fn ready(&self) -> RpcResult<String>;

    /// Get capabilities of the relay, which are different sets of configuration values.
    ///
    /// See also <https://github.com/ethereum/EIPs/blob/master/EIPS/eip-5792.md#wallet_getcapabilities>
    #[method(name = "getCapabilities")]
    async fn get_capabilities(&self, chains: Option<Vec<U64>>) -> RpcResult<RelayCapabilities>;

    /// Get all keys for an account.
    #[method(name = "getKeys")]
    async fn get_keys(&self, parameters: GetKeysParameters) -> RpcResult<GetKeysResponse>;

    /// Get all assets for an account.
    #[method(name = "getAssets")]
    async fn get_assets(&self, parameters: GetAssetsParameters) -> RpcResult<GetAssetsResponse>;

    /// Prepares a call bundle for a user.
    ///
    /// `with_extensions` exposes the request `Extensions`, into which the JWT
    /// auth layer inserts the verified [`VerifiedSub`] used for user-tied
    /// sponsorship quota.
    #[method(name = "prepareCalls", with_extensions)]
    async fn prepare_calls(
        &self,
        parameters: PrepareCallsParameters,
    ) -> RpcResult<PrepareCallsResponse>;

    /// Prepares an EOA to be upgraded.
    #[method(name = "prepareUpgradeAccount")]
    async fn prepare_upgrade_account(
        &self,
        parameters: PrepareUpgradeAccountParameters,
    ) -> RpcResult<PrepareUpgradeAccountResponse>;

    /// Send a signed call bundle.
    #[method(name = "sendPreparedCalls")]
    async fn send_prepared_calls(
        &self,
        parameters: SendPreparedCallsParameters,
    ) -> RpcResult<SendPreparedCallsResponse>;

    /// Upgrade an account.
    #[method(name = "upgradeAccount")]
    async fn upgrade_account(&self, parameters: UpgradeAccountParameters) -> RpcResult<()>;

    /// Get the authorization and initialization data for an account that is intended to be
    /// delegated.
    #[method(name = "getAuthorization")]
    async fn get_authorization(
        &self,
        parameters: GetAuthorizationParameters,
    ) -> RpcResult<GetAuthorizationResponse>;

    /// Get the status of a call batch that was sent via `send_prepared_calls`.
    ///
    /// The identifier of the batch is the value returned from `send_prepared_calls`.
    #[method(name = "getCallsStatus")]
    async fn get_calls_status(&self, parameters: BundleId) -> RpcResult<CallsStatus>;

    /// Get the history of call bundles for a given address.
    ///
    /// Returns paginated list of bundles with their status, transactions, and capabilities.
    #[method(name = "getCallsHistory")]
    async fn get_calls_history(
        &self,
        params: GetCallsHistoryParameters,
    ) -> RpcResult<GetCallsHistoryResponse>;

    /// Get the status of a call batch that was sent via `send_prepared_calls`.
    ///
    /// The identifier of the batch is the value returned from `send_prepared_calls`.
    #[method(name = "verifySignature")]
    async fn verify_signature(
        &self,
        parameters: VerifySignatureParameters,
    ) -> RpcResult<VerifySignatureResponse>;

    /// Add faucet funds to an address on a specific chain.
    #[method(name = "addFaucetFunds")]
    async fn add_faucet_funds(
        &self,
        parameters: AddFaucetFundsParameters,
    ) -> RpcResult<AddFaucetFundsResponse>;

    /// Perform a read-only `eth_call` against an allowlisted contract.
    ///
    /// This exists so a device does not have to depend on a third-party public
    /// RPC for reads it must make before it can trade. It is NOT a general
    /// node: see [`crate::rpc::READ_ALLOWLIST`] for what it will read, and the
    /// module docs there for why it is a list rather than a passthrough.
    ///
    /// `with_extensions` because the method requires a verified identity — it
    /// spends our provider quota on the caller's behalf.
    #[method(name = "ethCall", with_extensions)]
    async fn eth_call(&self, parameters: EthCallParameters) -> RpcResult<Bytes>;

    /// Report the caller's gas-sponsorship quota on a chain: cap, spend and
    /// remaining wei in the rolling window, when the oldest spend ages out,
    /// and the chain-wide breaker. Same reads `wallet_prepareCalls` decides on.
    ///
    /// `with_extensions` because the quota is keyed by the verified identity.
    #[method(name = "sponsorshipQuota", with_extensions)]
    async fn sponsorship_quota(
        &self,
        parameters: SponsorshipQuotaParameters,
    ) -> RpcResult<SponsorshipQuotaResponse>;

    /// Land every precall stored for `address` on `chainId` in one relay-paid
    /// transaction, without an intent from the user.
    ///
    /// A stored precall is otherwise only pulled into the next intent signed by
    /// the key it authorizes (`wallet_prepareCalls`), so a key granted to a signer
    /// the app never holds, such as a recovery key kept in a hardware wallet, would
    /// sit in storage and never reach the chain. On a chain the account is not
    /// delegated on yet, the 7702 authorization and the init precall ride along.
    ///
    /// The relay's funder pays the gas, so the call is gated by the sponsorship
    /// policy and booked against the caller's quota, hence `with_extensions`.
    #[method(name = "executePreCalls", with_extensions)]
    async fn execute_pre_calls(
        &self,
        parameters: ExecutePreCallsParameters,
    ) -> RpcResult<ExecutePreCallsResponse>;
}

/// Implementation of the Ithaca `relay_` namespace.
#[derive(Debug, Clone)]
pub struct Relay {
    inner: Arc<RelayInner>,
}

impl Relay {
    /// Create a new Ithaca relay module.
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        contracts: VersionedContracts,
        chains: Arc<Chains>,
        quote_signer: DynSigner,
        funder_signer: DynSigner,
        quote_config: QuoteConfig,
        price_oracle: PriceOracle,
        fee_recipient: Address,
        storage: RelayStorage,
        asset_info: AssetInfoServiceHandle,
        escrow_refund_threshold: u64,
        sponsorship_config: SponsorshipConfig,
        chain_sponsorship: std::collections::HashMap<ChainId, ChainSponsorshipConfig>,
        fee_payers: FeePayerConfig,
    ) -> Self {
        let sponsorship =
            SponsorshipEvaluator::new(sponsorship_config, chain_sponsorship, storage.clone());
        let inner = RelayInner {
            contracts,
            chains,
            fee_recipient,
            quote_signer,
            funder_signer,
            quote_config,
            price_oracle,
            storage,
            asset_info,
            escrow_refund_threshold,
            sponsorship,
            fee_payers,
            confirmed_intents: Mutex::new(LruMap::new(ByLength::new(2048))),
            block_timestamps: Mutex::new(LruMap::new(ByLength::new(4096))),
        };
        Self { inner: Arc::new(inner) }
    }

    /// Returns the [`RelayCapabilities`] for the given chain ids.
    pub async fn get_capabilities(&self, chains: Vec<ChainId>) -> RpcResult<RelayCapabilities> {
        let capabilities: FuturesUnordered<_> = chains
            .into_iter()
            .filter_map(|chain_id| {
                // Relay needs a chain endpoint to support a chain.
                let chain = self.inner.chains.get(chain_id)?;
                let provider = chain.provider().clone();
                let native_uid = chain.assets().native()?.0.clone();
                let fee_tokens = chain.assets().fee_tokens();

                Some(async move {
                    let fee_tokens: Vec<_> =
                        join_all(fee_tokens.into_iter().map(|(token_uid, token)| {
                            let provider = provider.clone();
                            let native_uid = native_uid.clone();
                            async move {
                                let rate = self
                                    .inner
                                    .price_oracle
                                    .native_conversion_rate(token_uid.clone(), native_uid)
                                    .await
                                    .ok_or(QuoteError::UnavailablePrice(token.address))?;
                                let symbol = self
                                    .inner
                                    .asset_info
                                    .get_asset_info_list(
                                        &provider,
                                        vec![Asset::infer_from_address(token.address)],
                                    )
                                    .await
                                    .ok()
                                    .and_then(|map| {
                                        map.iter()
                                            .next()
                                            .and_then(|(_, asset)| asset.metadata.symbol.clone())
                                    });
                                Ok(ChainFeeToken::new(token_uid, token, symbol, Some(rate)))
                            }
                        }))
                        .await
                        .into_iter()
                        .filter_map(|result: Result<_, QuoteError>| {
                            result
                                .inspect_err(
                                    |e| warn!(%chain_id, error = %e, "Failed to fetch fee token"),
                                )
                                .ok()
                        })
                        .collect();

                    Ok::<_, QuoteError>((
                        chain_id,
                        ChainCapabilities {
                            contracts: self.contracts().clone(),
                            fees: ChainFees {
                                recipient: self.inner.fee_recipient,
                                quote_config: self.inner.quote_config.clone(),
                                tokens: fee_tokens,
                            },
                        },
                    ))
                })
            })
            .collect();

        Ok(RelayCapabilities(
            capabilities
                .collect::<Vec<_>>()
                .await
                .into_iter()
                .filter_map(|result| {
                    result
                        .inspect_err(
                            |e| warn!(error = %e, "Failed to fetch capabilities for chain"),
                        )
                        .ok()
                })
                .collect(),
        ))
    }

    /// Estimates additional fees to be paid for a intent (e.g the current L1 DA fees).
    ///
    /// ## Opstack
    ///
    /// The fee is impacted by the L1 Base fee and the blob base fee.
    ///
    /// Returns fees in ETH.
    #[instrument(skip_all)]
    async fn estimate_extra_fee(
        &self,
        chain: &Chain,
        intent: &Intent,
        auth: Option<SignedAuthorization>,
        fees: &Eip1559Estimation,
        gas_estimate: &GasEstimate,
    ) -> Result<ExtraFeeInfo, RelayError> {
        // Include the L1 DA fees if we're on an OP or Arbitrum rollup.
        if chain.is_optimism() {
            // we only need the unsigned RLP data here because `estimate_l1_fee` will account for
            // signature overhead.
            let mut buf = Vec::new();
            if let Some(auth) = auth {
                TxEip7702 {
                    chain_id: chain.id(),
                    // we use random nonce as we don't yet know which signer will broadcast the
                    // intent
                    nonce: rand::random(),
                    gas_limit: gas_estimate.tx,
                    max_fee_per_gas: fees.max_fee_per_gas,
                    max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
                    to: self.contracts().orchestrator(),
                    input: intent.encode_execute(),
                    authorization_list: vec![auth],
                    ..Default::default()
                }
                .encode(&mut buf);
            } else {
                TxEip1559 {
                    chain_id: chain.id(),
                    nonce: rand::random(),
                    gas_limit: gas_estimate.tx,
                    max_fee_per_gas: fees.max_fee_per_gas,
                    max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
                    to: self.contracts().orchestrator().into(),
                    input: intent.encode_execute(),
                    ..Default::default()
                }
                .encode(&mut buf);
            }

            let l1_fee = chain.provider().estimate_l1_op_fee(buf.into()).await?;
            Ok(ExtraFeeInfo::Optimism { l1_fee })
        } else if chain.is_arbitrum() {
            let gas_estimate = chain
                .provider()
                .estimate_l1_arb_fee_gas(
                    chain.id(),
                    self.contracts().orchestrator(),
                    gas_estimate.tx,
                    *fees,
                    auth,
                    intent.encode_execute(),
                )
                .await?;

            Ok(ExtraFeeInfo::Arbitrum { gas_estimate })
        } else {
            Ok(ExtraFeeInfo::None)
        }
    }

    #[instrument(skip_all)]
    async fn estimate_fee(
        &self,
        intent: PartialIntent,
        chain_id: ChainId,
        prehash: bool,
        context: FeeEstimationContext,
    ) -> Result<(ChainAssetDiffs, Quote), RelayError> {
        let chain = self.inner.chains.ensure_chain(chain_id)?;

        let provider = chain.provider().clone();
        let (native_uid, _) =
            chain.assets().native().ok_or(RelayError::UnsupportedChain(chain_id))?;
        let (token_uid, token) = chain
            .assets()
            .find_by_address(context.fee_token)
            .ok_or(QuoteError::UnsupportedFeeToken(context.fee_token))
            .inspect_err(|_| {
                let supported_fee_tokens: Vec<_> =
                    chain.assets().fee_tokens().into_iter().map(|(_, desc)| desc.address).collect();
                warn!(
                    %chain_id,
                    fee_token = %context.fee_token,
                    supported = ?supported_fee_tokens,
                    "unsupported fee token supplied"
                );
            })?;

        // create key
        let mock_key = KeyWith712Signer::random_admin(context.key.key_type())
            .map_err(RelayError::from)
            .and_then(|k| k.ok_or_else(|| RelayError::Keys(KeysError::UnsupportedKeyType)))?;
        // create a mock transaction signer
        let mock_from = Address::random();

        // Prepare futures for concurrent execution
        // Fetch balance for fee_payer (already coalesced to EOA if not specified)
        let fee_payer_balance_fut = self.get_assets(GetAssetsParameters::for_asset_on_chain(
            context.fee_payer,
            chain_id,
            context.fee_token,
        ));

        let priority_fee_percentiles = [chain.fee_config().priority_fee_percentile];
        let fee_history_fut = provider.get_fee_history(
            EIP1559_FEE_ESTIMATION_PAST_BLOCKS,
            Default::default(),
            &priority_fee_percentiles,
        );

        let native_price_fut =
            self.inner.price_oracle.native_conversion_rate(token_uid.clone(), native_uid.clone());

        // Execute all futures in parallel and handle errors
        let (fee_token_balance, fee_history, eth_price) = try_join!(
            async {
                fee_payer_balance_fut
                    .await
                    .map(|r| r.balance_on_chain(chain_id, context.fee_token.into()))
                    .map_err(RelayError::internal)
            },
            async { fee_history_fut.await.map_err(RelayError::from) },
            async { Ok(native_price_fut.await) }
        )?;

        let fee_token_funding = intent
            .fund_transfers
            .iter()
            .filter(|_| context.fee_payer == intent.eoa)
            .filter(|(token, _)| *token == context.fee_token)
            .map(|(_, amount)| amount)
            .sum::<U256>();

        // Build state overrides for simulation
        let overrides = chain
            .build_simulation_overrides(&intent, &context, mock_from, fee_token_balance)
            .await?
            .build();
        let account = Account::new(intent.eoa, &provider).with_overrides(overrides.clone());

        let orchestrator =
            self.get_supported_orchestrator(&account, &provider).await?.with_overrides(overrides);

        debug!(
            %chain_id,
            fee_token = ?token,
            ?fee_history,
            ?eth_price,
            orchestrator_version = ?orchestrator.version(),
            "Got fee parameters"
        );

        let native_fee_estimate = chain.fee_config().estimate_eip1559_fees(&fee_history);

        let Some(eth_price) = eth_price else {
            return Err(QuoteError::UnavailablePrice(token.address).into());
        };
        let payment_per_gas = (native_fee_estimate.max_fee_per_gas as f64
            * 10u128.pow(token.decimals as u32) as f64)
            / f64::from(eth_price);

        // fill intent - use the appropriate version based on orchestrator
        let mut intent_to_sign = Intent::for_orchestrator(
            orchestrator.version().expect("orchestrator version should be set"),
        )
        .with_eoa(intent.eoa)
        .with_execution_data(intent.execution_data.clone())
        .with_nonce(intent.nonce)
        .with_payer(intent.payer.unwrap_or_default())
        .with_payment_token(token.address)
        .with_payment_recipient(self.inner.fee_recipient)
        .with_supported_account_implementation(intent.delegation_implementation)
        .with_encoded_pre_calls(
            intent.pre_calls.into_iter().map(|pre_call| pre_call.abi_encode().into()).collect(),
        )
        .with_encoded_fund_transfers(
            intent
                .fund_transfers
                .into_iter()
                .map(|(token, amount)| Transfer { token, amount }.abi_encode().into())
                .collect(),
        );

        // For multichain intents, set the interop flag
        if !context.intent_kind.is_single() {
            intent_to_sign = intent_to_sign.with_interop();
        }

        // For MultiOutput intents, set the settler address and context
        if let IntentKind::MultiOutput { settler_context, .. } = &context.intent_kind {
            self.inner.chains.interop().ok_or(QuoteError::MultichainDisabled)?;
            intent_to_sign = intent_to_sign
                .with_settler(self.inner.chains.settler_address(chain.id())?)
                .with_settler_context(settler_context.clone());
        }

        if !intent_to_sign.encoded_fund_transfers().is_empty() {
            intent_to_sign = intent_to_sign.with_funder(self.contracts().funder());
        }

        // For simulation purposes we only simulate with a payment of 1 unit of the fee token. This
        // should be enough to simulate the gas cost of paying for the intent for most (if not all)
        // ERC20s.
        //
        // Additionally, we included a balance override of `balance + 1` unit of the fee token,
        // which ensures the simulation never reverts. Whether the user can actually really
        // pay for the intent execution or not is determined later and communicated to the
        // client.
        intent_to_sign.set_payment(U256::from(1));

        if intent_to_sign.is_interop() {
            // For multichain intents, add a mocked merkle signature
            intent_to_sign = intent_to_sign
                .with_mock_merkle_signature(
                    &context.intent_kind,
                    orchestrator.versioned_contract(),
                    chain.id(),
                    &mock_key,
                    &context.key,
                    prehash,
                )
                .await
                .map_err(RelayError::from)?;
        } else {
            // For single chain intents, sign the intent directly
            let signature = mock_key
                .sign_payload_hash(
                    intent_to_sign
                        .compute_eip712_data(orchestrator.versioned_contract(), chain.id())?
                        .0,
                )
                .await
                .map_err(RelayError::from)?;

            intent_to_sign =
                intent_to_sign.with_signature(context.key.wrap_signature(signature, prehash));
        };

        let gas_schedule = chain.gas_schedule();
        let gas_validation_offset =
            // Account for gas variation in P256 sig verification.
            if context.key.key_type().is_secp256k1() { U256::ZERO } else { P256_GAS_BUFFER }
                // Account for the case when we change zero fee token balance to non-zero, thus skipping a cold storage write
                // We're adding 1 wei to the balance in build_simulation_overrides, so it will be non-zero if fee_token_balance is zero
                + if fee_token_balance.is_zero() && !context.fee_token.is_zero() {
                    U256::from(gas_schedule.new_slot_surcharge)
                } else {
                    U256::ZERO
                };

        // Simulate the intent
        let simulate = async |intent: &Intent| {
            orchestrator
                .simulate_execute(
                    mock_from,
                    self.contracts().get_simulator_for_orchestrator(*orchestrator.address()),
                    intent,
                    self.inner.asset_info.clone(),
                    gas_validation_offset,
                    chain.sim_mode(),
                    context.calculate_asset_deficits,
                    chain.erc20_slots(),
                )
                .await
        };
        let mut simulated = simulate(&intent_to_sign).await;
        // why: a sponsored intent goes on chain with no payment, so `pay` and any policy hook
        // on it never run. A revert the simulated fee alone causes (a key's spend limit, a
        // policy that pins no fee receiver) must not refuse it.
        //
        // shortcut: the second run keeps the balance override of `balance + 1`, and no fee
        // takes that unit. Calls that need exactly one unit more than the balance pass here
        // and are refused by the signer's check at send. Drop the unit from the override if
        // that late refusal ever matters.
        let reverted = matches!(
            &simulated,
            Err(RelayError::Intent(err)) if matches!(**err, IntentError::IntentRevert(_))
        );
        let zero_fee = reverted
            && matches!(context.intent_kind, IntentKind::Single { sponsored: true })
            && intent_to_sign.payer().is_zero();
        if zero_fee {
            intent_to_sign.set_payment(U256::ZERO);
            let signature = mock_key
                .sign_payload_hash(
                    intent_to_sign
                        .compute_eip712_data(orchestrator.versioned_contract(), chain.id())?
                        .0,
                )
                .await
                .map_err(RelayError::from)?;
            intent_to_sign =
                intent_to_sign.with_signature(context.key.wrap_signature(signature, prehash));
            simulated = simulate(&intent_to_sign).await;
        }
        let (asset_diffs, mut asset_deficits, gas_results) = simulated?;

        let intrinsic_gas = approx_intrinsic_cost(
            &intent_to_sign.encode_execute(),
            if context.undelegated_authorization.is_some() {
                gas_schedule.empty_authority
            } else {
                0
            },
        );

        let mut gas_estimate = GasEstimate::from_combined_gas(
            gas_results.gCombined.to(),
            intrinsic_gas,
            &self.inner.quote_config,
        );
        debug!(eoa = %intent.eoa, gas_estimate = ?gas_estimate, "Estimated intent");

        // Fill combinedGas
        intent_to_sign = intent_to_sign.with_combined_gas(U256::from(gas_estimate.intent));
        // Calculate the real fee
        let extra_fee_info = self
            .estimate_extra_fee(
                &chain,
                &intent_to_sign,
                context.undelegated_authorization.clone(),
                &native_fee_estimate,
                &gas_estimate,
            )
            .await?;

        // this should return zero on all non-arbitrum chains, we add this to the gaslimit
        gas_estimate.tx += extra_fee_info.extra_gas();

        let extra_fee_native = extra_fee_info.extra_fee();
        let extra_payment =
            extra_fee_native * U256::from(10u128.pow(token.decimals as u32)) / eth_price;

        debug!(
            chain_id = %chain.id(),
            %extra_payment,
            %extra_fee_native,
            %eth_price,
            "Calculated extra payment"
        );

        // Fill empty dummy signature
        intent_to_sign =
            intent_to_sign.with_signature(bytes!("")).with_funder_signature(bytes!(""));

        // Fill payment information
        //
        // If the fee has already been specified (multichain inputs only), we only simulate to get
        // asset diffs. Otherwise, we simulate to get the fee.
        //
        // A quote simulated with no fee charges none, whatever the caller does with it later:
        // its simulation never proved the account can pay.
        let payment_amount = if zero_fee {
            U256::ZERO
        } else {
            context.intent_kind.multi_input_fee().unwrap_or(
                extra_payment + U256::from((payment_per_gas * gas_estimate.tx as f64).ceil()),
            )
        };
        intent_to_sign.set_payment(payment_amount);

        // Find amount of fee token spent by this intent if payed by the user.
        let fee_token_spending = asset_diffs
            .0
            .iter()
            .filter(|_| intent_to_sign.payer().is_zero())
            .find(|(address, _)| *address == context.fee_payer)
            .and_then(|(_, diffs)| {
                diffs.iter().find(|diff| diff.address.unwrap_or_default() == context.fee_token)
            })
            .map(|diff| {
                if diff.direction.is_outgoing() {
                    // intent spent entire funding along with some extra amount
                    diff.value.saturating_add(fee_token_funding)
                } else {
                    // the actual spending here might be negative but we cap it at
                    // `fee_token_funding` as this is the maximum amount that can be spent on the
                    // fees (everything else is received after fee payment)
                    fee_token_funding.saturating_sub(diff.value)
                }
            })
            .unwrap_or(fee_token_funding);

        // Calculate fee token deficit accounting for any additional spending.
        let fee_token_deficit = intent_to_sign.total_payment_max_amount().saturating_sub(
            fee_token_balance.saturating_add(fee_token_funding).saturating_sub(fee_token_spending),
        );

        // Record fee token deficit in asset deficits only if no fee_payer was specified
        // If there's a fee_payer, the deficit is their responsibility, not the user's
        if !fee_token_deficit.is_zero() && intent_to_sign.payer().is_zero() {
            if let Some(existing) = asset_deficits
                .0
                .iter_mut()
                .find(|asset| asset.address.unwrap_or_default() == context.fee_token)
            {
                existing.deficit += intent_to_sign.total_payment_max_amount();
                existing.required += intent_to_sign.total_payment_max_amount();
            } else if let Some(metadata) = self
                .inner
                .asset_info
                .get_asset_info_list(&provider, vec![Asset::Token(context.fee_token)])
                .await?
                .remove(&Asset::Token(context.fee_token))
                .map(|info| info.metadata)
            {
                asset_deficits.0.push(AssetDeficit {
                    address: (!context.fee_token.is_zero()).then_some(context.fee_token),
                    metadata,
                    required: intent_to_sign.total_payment_max_amount() + fee_token_spending,
                    deficit: fee_token_deficit,
                    fiat: None,
                });
            } else {
                debug!(fee_token = %context.fee_token, "No metadata found for fee token");
            }
        }

        let expected_cost = expected_sponsored_cost(
            gas_results.gUsed.saturating_to::<u64>() + intrinsic_gas + extra_fee_info.extra_gas(),
            (fee_history.latest_block_base_fee().unwrap_or_default()
                + native_fee_estimate.max_priority_fee_per_gas)
                .min(native_fee_estimate.max_fee_per_gas),
        );

        let quote = Quote {
            chain_id,
            payment_token_decimals: token.decimals,
            intent: intent_to_sign,
            extra_payment,
            eth_price,
            tx_gas: gas_estimate.tx,
            native_fee_estimate,
            authorization_address: context
                .undelegated_authorization
                .as_ref()
                .map(|auth| auth.address),
            additional_authorization: context.additional_authorization.map(|(_, auth)| auth),
            orchestrator: *orchestrator.address(),
            fee_token_deficit,
            asset_deficits,
            expected_cost,
        };

        // Create ChainAssetDiffs with populated fiat values including fee
        let chain_asset_diffs =
            ChainAssetDiffs::new(asset_diffs, &quote, &self.inner.chains, &self.inner.price_oracle)
                .await?;

        Ok((chain_asset_diffs, quote))
    }

    #[instrument(skip_all)]
    async fn send_intents(
        &self,
        quotes: SignedQuotes,
        capabilities: SendPreparedCallsCapabilities,
        signature: Bytes,
    ) -> RpcResult<BundleId> {
        // if we do **not** get an error here, then the quote ttl must be in the past, which means
        // it is expired
        if SystemTime::now().duration_since(quotes.ty().ttl).is_ok() {
            return Err(QuoteError::QuoteExpired.into());
        }

        // If any of the quotes have deficits, return an error
        if quotes.ty().quotes.iter().any(|q| q.has_deficits())
            || quotes.ty().fee_payer_quote.as_ref().is_some_and(|fp| fp.has_deficits())
        {
            return Err(QuoteError::QuoteHasDeficits.into());
        }

        // this can be done by just verifying the signature & intent hash against the rfq
        // ticket from `relay_estimateFee`'
        if !quotes
            .recover_address()
            .is_ok_and(|address| address == self.inner.quote_signer.address())
        {
            return Err(QuoteError::InvalidQuoteSignature.into());
        }

        let bundle_id = BundleId(*quotes.hash());

        // A quote with a subject was held at prepare. Claiming the hold is what lets it through,
        // once: the holds bound what quotes can cost, which only works if each spends one.
        let hold = quotes.ty().quota_subject.is_some().then(|| quotes.ty().digest());
        if let Some(digest) = hold
            && !self
                .inner
                .storage
                .claim_sponsorship(digest, Utc::now() + SENT_SPONSORSHIP_HOLD)
                .await
                .map_err(RelayError::from)?
        {
            // why: a transport retries a send whose answer it lost, and that send went out. The
            // bundle id is all it needs; nothing is sent again.
            let storage = &self.inner.storage;
            if !storage.get_bundle_transactions(bundle_id).await?.is_empty()
                || storage.get_interop_status(bundle_id).await?.is_some()
            {
                return Ok(bundle_id);
            }
            return Err(QuoteError::QuoteAlreadySent.into());
        }
        let ttl = quotes.ty().ttl;

        // Use multichain workflow if there's a merkle root OR a fee_payer quote
        let sent =
            if quotes.ty().multi_chain_root.is_none() && quotes.ty().fee_payer_quote.is_none() {
                self.send_single_chain_intent(&quotes, capabilities, signature, bundle_id).await
            } else {
                self.send_multichain_intents(quotes, capabilities, signature, bundle_id).await
            };

        if sent.is_err()
            && let Some(digest) = hold
        {
            // why: nothing went out, so the same signed quote may still be sent, which is what
            // a transport retry does. Dropping the hold would turn that into "already sent".
            self.inner
                .storage
                .unclaim_sponsorship(digest, DateTime::<Utc>::from(ttl) + SPONSORSHIP_HOLD_MARGIN)
                .await
                .map_err(RelayError::from)?;
        }
        sent
    }

    #[instrument(skip_all)]
    async fn prepare_tx(
        &self,
        bundle_id: BundleId,
        mut quote: Quote,
        role: QuoteRole,
        capabilities: SendPreparedCallsCapabilities,
        signature: Bytes,
        sponsorship: Option<(QuotaSubject, B256)>,
    ) -> RpcResult<RelayTransaction> {
        role.check(&quote)?;

        let chain_id = quote.chain_id;
        // todo: chain support should probably be checked before we send txs
        let provider = self.provider(chain_id)?;

        let authorization_address = quote.authorization_address;

        // Fill Intent with the fee payment signature (if exists).
        quote.intent = quote
            .intent
            .with_payment_signature(capabilities.fee_signature.clone())
            .with_signature(signature);

        // Compute EIP-712 digest for the intent
        let (eip712_digest, _) = quote.intent.compute_eip712_data(
            self.contracts().get_versioned_orchestrator(quote.orchestrator)?,
            chain_id,
        )?;

        // Sign fund transfers if any
        if !quote.intent.encoded_fund_transfers().is_empty() {
            // Set funder contract address and sign
            quote.intent = quote
                .intent
                .with_funder_signature(
                    self.inner
                        .funder_signer
                        .sign_payload_hash(eip712_digest)
                        .await
                        .map_err(RelayError::from)?,
                )
                .with_funder(self.contracts().funder());
        }

        // Set non-eip712 payment fields. Since they are not included into the signature so we
        // need to enforce it here.
        let payment_amount = quote.intent.pre_payment_max_amount();
        quote.intent.set_payment(payment_amount);

        // we have a list of potential auths
        let mut authorization_list = Vec::new();

        // if the additional auth exists, push it
        authorization_list.extend(quote.additional_authorization.clone());

        // If there's an authorization address in the quote, we need to fetch the signed one
        // from storage.
        // todo: we should probably fetch this before sending any tx
        let authorization = if authorization_address.is_some() {
            self.inner
                .storage
                .read_account(quote.intent.eoa())
                .await
                .map(|opt| opt.map(|acc| acc.signed_authorization))?
        } else {
            None
        };

        // push auth if exists
        authorization_list.extend(authorization.clone());

        // check that the authorization item matches what's in the quote
        if quote.authorization_address != authorization.as_ref().map(|auth| auth.address) {
            return Err(AuthError::InvalidAuthItem {
                expected: quote.authorization_address,
                got: authorization.map(|auth| auth.address),
            }
            .into());
        }

        if let Some(auth) = &authorization {
            // todo: same as above
            if !auth.inner().chain_id().is_zero() {
                return Err(AuthError::AuthItemNotChainAgnostic.into());
            }

            let expected_nonce = provider
                .get_transaction_count(*quote.intent.eoa())
                .await
                .map_err(RelayError::from)?;

            if expected_nonce != auth.nonce {
                return Err(AuthError::AuthItemInvalidNonce {
                    expected: expected_nonce,
                    got: auth.nonce,
                }
                .into());
            }
        } else {
            let account = Account::new(*quote.intent.eoa(), provider);
            // todo: same as above
            if !account.is_delegated().await? {
                return Err(AuthError::EoaNotDelegated(*quote.intent.eoa()).into());
            }
        }

        // set our payment recipient
        quote.intent = quote.intent.with_payment_recipient(self.inner.fee_recipient);

        // A quote the user pays for counts against nobody, even in a bundle with one that is
        // sponsored.
        let (quota_subject, sponsorship_hold) =
            sponsorship.filter(|_| quote.intent.total_payment_max_amount().is_zero()).unzip();
        let tx = RelayTransaction::new(quote, authorization_list, eip712_digest)
            .with_bundle_id(bundle_id)
            .with_sponsorship_hold(sponsorship_hold)
            .with_quota_subject(quota_subject);
        self.inner.storage.add_bundle_tx(bundle_id, tx.id).await?;

        Ok(tx)
    }

    /// Get keys from an account across multiple chains.
    #[instrument(skip_all)]
    async fn get_keys(&self, request: GetKeysParameters) -> Result<GetKeysResponse, RelayError> {
        // If chains specified, ensure they are supported,
        // if any are not supported, return an error,
        // if no chains specified, use all supported chains
        let chains = if request.chain_ids.is_empty() {
            self.inner.chains.chain_ids_iter().copied().collect()
        } else {
            for &chain_id in &request.chain_ids {
                self.inner.chains.ensure_chain(chain_id)?;
            }
            request.chain_ids.clone()
        };

        // Query keys from all requested chains in parallel and bubble errors
        let address = request.address;
        let (keys, metadata) = join!(
            chains
                .into_iter()
                .map(|chain_id| async move {
                    self.get_keys_for_chain(address, chain_id)
                        .await
                        .map(|keys| (U64::from(chain_id), keys))
                })
                .collect::<FuturesUnordered<_>>()
                .try_collect::<GetKeysResponse>(),
            self.inner.storage.read_key_metadata(address),
        );
        let mut keys = keys?;

        // why: the metadata is a sign-in hint, so a failed read leaves keys without it instead
        // of failing the call. It is joined only onto keys the account holds, so a row left by
        // a bundle that never landed is never read.
        match metadata {
            Ok(metadata) if !metadata.is_empty() => {
                for key in keys.values_mut().flatten() {
                    key.authorize_key.metadata = metadata.get(&key.hash).cloned();
                }
            }
            Ok(_) => {}
            Err(err) => warn!(%address, error = %err, "Failed to read key metadata"),
        }

        Ok(keys)
    }

    /// Get keys from an account on a specific chain.
    #[instrument(skip_all)]
    async fn get_keys_for_chain(
        &self,
        address: Address,
        chain_id: ChainId,
    ) -> Result<Vec<AuthorizeKeyResponse>, RelayError> {
        match self.get_keys_onchain_single(address, chain_id).await {
            Ok(keys) => Ok(keys),
            Err(err) => {
                // We check our storage, since it might have been called after createAccount, but
                // before its onchain commit.
                if let RelayError::Auth(auth_err) = &err
                    && auth_err.is_eoa_not_delegated()
                    && let Some(account) = self.inner.storage.read_account(&address).await?
                {
                    return account.authorized_keys();
                }
                Err(err)
            }
        }
    }

    /// Get keys from an account onchain for a specific chain.
    #[instrument(skip_all)]
    async fn get_keys_onchain_single(
        &self,
        address: Address,
        chain_id: ChainId,
    ) -> Result<Vec<AuthorizeKeyResponse>, RelayError> {
        let account = Account::new(address, self.provider(chain_id)?);

        let (is_delegated, keys) = join!(account.is_delegated(), account.keys());

        if !is_delegated? {
            return Err(AuthError::EoaNotDelegated(address).boxed().into());
        }

        // Get all keys from account
        let keys = keys.map_err(RelayError::from)?;

        // Get all permissions from non admin keys
        let mut permissioned_keys = account
            .permissions(keys.iter().filter(|(_, key)| !key.isSuperAdmin).map(|(hash, _)| *hash))
            .await
            .map_err(RelayError::from)?;

        Ok(keys
            .into_iter()
            .map(|(hash, key)| AuthorizeKeyResponse {
                hash,
                authorize_key: AuthorizeKey {
                    key,
                    permissions: permissioned_keys.remove(&hash).unwrap_or_default(),
                    metadata: None,
                },
            })
            .collect())
    }

    /// Returns an iterator over all installed [`Chain`]s.
    pub fn chains(&self) -> impl Iterator<Item = &Chain> {
        self.inner.chains.chains_iter()
    }

    /// Returns the chain [`DynProvider`].
    pub fn provider(&self, chain_id: ChainId) -> Result<DynProvider, RelayError> {
        Ok(self.inner.chains.ensure_chain(chain_id)?.provider().clone())
    }

    /// Converts authorized keys into a list of [`Call`].
    fn authorize_into_calls(&self, keys: Vec<AuthorizeKey>) -> Result<Vec<Call>, KeysError> {
        let mut calls = Vec::with_capacity(keys.len());
        for key in keys {
            // additional_calls: permission & account registry
            let (authorize_call, additional_calls) = key.into_calls()?;
            calls.push(authorize_call);
            calls.extend(additional_calls);
        }
        Ok(calls)
    }

    /// Given a key hash and a list of [`PreCall`], it tries to find a key for the requested
    /// identity.
    ///
    /// If it cannot find it, it will attempt to fetch it from storage or on-chain.
    ///
    /// If it's not found in the storage or on-chain, it checks if the identity is derived from the
    /// root EOA key, and if so, returns the root EOA key.
    #[instrument(skip_all)]
    async fn try_find_key(
        &self,
        identity: &IdentityParameters,
        pre_calls: &[SignedCall],
        chain_id: ChainId,
    ) -> Result<Option<IntentKey<Key>>, RelayError> {
        if identity.key.is_eoa_root_key() {
            return Ok(Some(IntentKey::EoaRootKey));
        }

        for pre_call in pre_calls {
            if let Some(key) = pre_call
                .authorized_keys()?
                .iter()
                .find(|key| key.key_hash() == identity.key.key_hash())
            {
                return Ok(Some(IntentKey::StoredKey(key.clone())));
            }
        }

        // Get keys for the specific chain (treat errors as no keys available)
        if let Some(key) = self
            .get_keys_for_chain(identity.root_eoa, chain_id)
            .await?
            .iter()
            .find(|k| k.hash == identity.key.key_hash())
            .map(|k| k.authorize_key.key.clone())
        {
            return Ok(Some(IntentKey::StoredKey(key)));
        }

        Ok(None)
    }

    /// Generates all calls from a [`PrepareCallsParameters`].
    fn generate_calls(&self, request: &PrepareCallsParameters) -> Result<Vec<Call>, RelayError> {
        // Generate all calls that will authorize  keys and set their permissions
        let authorize_calls =
            self.authorize_into_calls(request.capabilities.authorize_keys.clone())?;

        // Generate all revoke key calls
        let revoke_calls =
            request.capabilities.revoke_keys.iter().flat_map(|key| key.clone().into_calls());

        // Merges all previously generated calls.
        Ok(authorize_calls.into_iter().chain(request.calls.clone()).chain(revoke_calls).collect())
    }

    /// Returns the orchestrator if it's supported, otherwise returns an error.
    async fn get_supported_orchestrator<P: Provider + Clone>(
        &self,
        account: &Account<P>,
        provider: P,
    ) -> Result<Orchestrator<P>, RelayError> {
        let address = account.get_orchestrator().await?;
        let versioned_contract = self.contracts().get_versioned_orchestrator(address)?;
        Ok(Orchestrator::new(versioned_contract.clone(), provider))
    }

    /// Checks if a delegation implementation needs upgrading.
    ///
    /// Returns Some(new_impl) if upgrade needed, None if current.
    /// Returns error if delegation is neither current nor legacy (unsupported).
    fn maybe_delegation_upgrade(
        &self,
        current_implementation: Address,
    ) -> Result<Option<Address>, RelayError> {
        let current = self.contracts().delegation_implementation();

        // Check if it's the current implementation (up to date)
        if current_implementation == current {
            return Ok(None);
        }

        // Check if it's a legacy implementation (needs upgrade)
        if self.contracts().legacy_delegations().any(|c| c == current_implementation) {
            return Ok(Some(current));
        }

        // It's neither current nor legacy - this is an error
        Err(AuthError::InvalidDelegation(current_implementation).into())
    }

    /// Simulates the account initialization call.
    async fn simulate_init(
        &self,
        account: &CreatableAccount,
        chain_id: ChainId,
    ) -> Result<(), RelayError> {
        // Get the delegation implementation from the stored authorization
        let delegation_impl = Account::new(account.address, self.provider(chain_id)?)
            .with_delegation_override(account.signed_authorization.address())
            .delegation_implementation()
            .await?
            .ok_or_else(|| {
                RelayError::Auth(
                    AuthError::InvalidDelegationProxy(*account.signed_authorization.address())
                        .boxed(),
                )
            })?;

        // Ensures that initialization precall works
        self.estimate_fee(
            PartialIntent {
                eoa: account.address,
                execution_data: Vec::<Call>::new().abi_encode().into(),
                nonce: U256::from_be_bytes(B256::random().into()) << 64,
                payer: None,
                pre_calls: vec![account.pre_call.clone()],
                fund_transfers: vec![],
                delegation_implementation: delegation_impl,
            },
            chain_id,
            false,
            FeeEstimationContext {
                fee_token: Address::ZERO,
                fee_payer: account.address,
                undelegated_authorization: Some(account.signed_authorization.clone()),
                key: IntentKey::EoaRootKey,
                additional_authorization: None,
                intent_kind: IntentKind::Single { sponsored: false },
                state_overrides: Default::default(),
                balance_overrides: Default::default(),
                calculate_asset_deficits: false,
            },
        )
        .await?;

        Ok(())
    }

    /// Builds a chain intent.
    #[instrument(skip_all)]
    async fn build_intent(
        &self,
        request: &PrepareCallsParameters,
        identity: &IdentityParameters,
        delegation_status: &DelegationStatus,
        nonce: U256,
        intent_kind: IntentKind,
        calculate_asset_deficits: bool,
    ) -> Result<(ChainAssetDiffs, Quote), RelayError> {
        let eoa = identity.root_eoa;
        let key_hash = identity.key.key_hash();

        let provider = self.provider(request.chain_id)?;

        let mut account = Account::new(eoa, &provider);
        if let Some(stored) = delegation_status.stored_account() {
            account = account.with_overrides(stored.state_overrides()?);
        }

        let delegation_implementation = delegation_status
            .try_implementation()
            .unwrap_or(self.contracts().delegation_implementation());

        let seq_to_stored_precalls = self
            .inner
            .storage
            .read_precalls_for_eoa(request.chain_id, eoa)
            .await?
            .into_iter()
            // Only retain precalls that are relevant for this intent's signing key.
            .filter(|call| {
                call.calls().is_ok_and(|calls| {
                    calls.iter().any(|call| call.decode_precall_key_hash() == Some(key_hash))
                })
            })
            .sorted_by_key(|call| call.nonce)
            .fold(HashMap::new(), |mut acc, call| {
                acc.entry(call.nonce >> 64).or_insert_with(Vec::new).push(call);
                acc
            });

        let mut stored_precalls = Vec::new();
        for (seq_key, calls) in seq_to_stored_precalls {
            let mut nonce = account.get_nonce_for_sequence(U192::from(seq_key)).await?;
            for call in calls {
                if call.nonce == nonce {
                    stored_precalls.push(call);
                    nonce += U256::from(1);
                } else if call.nonce < nonce {
                    // Remove if nonce is already used.
                    self.inner.storage.remove_precall(request.chain_id, eoa, call.nonce).await?;
                } else {
                    // If nonce is greater, we have a nonce gap which we should skip.
                    break;
                }
            }
        }

        let mut pre_calls = request
            .capabilities
            .pre_calls
            .iter()
            .cloned()
            .chain(stored_precalls)
            .collect::<Vec<_>>();

        let mut calls = request.calls.clone();

        // Check if upgrade is needed (only for delegated accounts)
        let upgrade = self.maybe_delegation_upgrade(delegation_implementation)?;

        let mut additional_authorization = None;

        // delegate the fee payer if it is stored, only adding a precall if it's for delegation to
        // an ithaca account, assuming the configured delegation account is an ithaca account.
        if let Some(fee_payer) = request.capabilities.meta.fee_payer {
            // check if delegation is needed
            let delegation_status = self.delegation_status(&fee_payer, request.chain_id).await?;

            if let DelegationStatus::Stored { account, implementation } = delegation_status {
                // check if the implementation is at least v0.5.6. before ithaca account v0.5.6, the
                // contracts had a check which required all precalls to be signed by the eoa
                if self.is_ithaca_account(implementation, semver::Version::new(0, 5, 6)) {
                    // put the delegation as the first call
                    pre_calls.insert(0, account.pre_call.clone());
                    additional_authorization = Some((fee_payer, account.signed_authorization))
                }
            }
        }

        // Find the key that authorizes this intent
        let key = if delegation_status.is_unknown() {
            IntentKey::EoaRootKey
        } else {
            self.try_find_key(identity, &pre_calls, request.chain_id)
                .await?
                .ok_or(KeysError::UnknownKeyHash(key_hash))?
        };

        // why: the upgrade is a self-call only an admin key may make; a session key's bundle
        // would revert on it, so that bundle runs on the old implementation instead.
        if let Some(new_impl) = upgrade.filter(|_| may_upgrade(&key)) {
            calls.push(Call::upgrade_proxy_account(new_impl));
        }

        // We only apply client-supplied state overrides on intents on the destination chain
        let (state_overrides, balance_overrides) = match intent_kind {
            IntentKind::Single { .. } | IntentKind::MultiOutput { .. } => {
                (request.state_overrides.clone(), request.balance_overrides.clone())
            }
            _ => (Default::default(), Default::default()),
        };

        let undelegated_authorization = delegation_status
            .stored_account()
            .map(|acc| acc.signed_authorization.clone())
            .or_else(|| {
                delegation_status.is_unknown().then(|| {
                    SignedAuthorization::new_unchecked(
                        Authorization {
                            chain_id: U256::from(request.chain_id),
                            address: self.contracts().delegation_proxy(),
                            nonce: 0,
                        },
                        0,
                        U256::ZERO,
                        U256::ZERO,
                    )
                })
            });

        // Call estimateFee to give us a quote with a complete intent that the user can sign
        let (asset_diff, mut quote) = self
            .estimate_fee(
                PartialIntent {
                    eoa: identity.root_eoa,
                    execution_data: calls.abi_encode().into(),
                    nonce,
                    payer: request.capabilities.meta.fee_payer,
                    // stored PreCall should come first since it's been signed by the root
                    // EOA key.
                    pre_calls: delegation_status
                        .stored_account()
                        .iter()
                        .map(|acc| acc.pre_call.clone())
                        .chain(pre_calls)
                        .collect(),
                    // sort fund transfers by token address to ensure that native comes first as
                    // required by the orchestrator
                    fund_transfers: intent_kind
                        .fund_transfers()
                        .into_iter()
                        .sorted_by_key(|(token, _)| *token)
                        .collect(),
                    delegation_implementation,
                },
                request.chain_id,
                identity.key.prehash(),
                FeeEstimationContext {
                    // fee_token should have been set in the beginning of prepare_calls_inner if it
                    // was not provided by the user
                    fee_token: request.capabilities.meta.fee_token.unwrap_or(Address::ZERO),
                    fee_payer: request.capabilities.meta.fee_payer.unwrap_or(identity.root_eoa),
                    undelegated_authorization,
                    additional_authorization,
                    key,
                    intent_kind,
                    state_overrides,
                    balance_overrides,
                    calculate_asset_deficits,
                },
            )
            .await
            .inspect_err(|err| {
                error!(
                    %err,
                    "Failed to create a quote.",
                );
            })?;

        if delegation_status.is_unknown() {
            // send_prepared_calls will identify unknown account quotes (and reject them) by
            // looking at the quote's authorization_address
            quote.authorization_address = Some(Address::ZERO);
        }

        Ok((asset_diff, quote))
    }

    /// Checks if the provided address points to an ithaca account, with the desired version or
    /// higher.
    fn is_ithaca_account(&self, implementation: Address, min_version: semver::Version) -> bool {
        self.contracts()
            .get_delegation_implementation_version(implementation)
            .map(|v| v >= min_version)
            .unwrap_or(false)
    }

    #[instrument(skip_all)]
    async fn prepare_calls_inner(
        &self,
        mut request: PrepareCallsParameters,
        caller: Caller<'_>,
    ) -> RpcResult<PrepareCallsResponse> {
        // Checks calls and precall calls in the request
        request.check_calls(self.contracts().delegation_implementation())?;
        // Bounds the slot lookups a client's balance overrides can ask for.
        request.balance_overrides.check_account_limit().map_err(RelayError::from)?;

        let provider = self.provider(request.chain_id)?;

        // Get delegation status and ensure fee_token is set (only for non-pre_call)
        let delegation_status = if let Some(from) = request.from {
            // Fetch account assets and status in parallel if we need to auto-select fee token
            if !request.capabilities.pre_call && request.capabilities.meta.fee_token.is_none() {
                let chain = self.inner.chains.ensure_chain(request.chain_id)?;
                let fee_payer = request.capabilities.meta.fee_payer.unwrap_or(from);

                let (status, _) =
                    tokio::try_join!(self.delegation_status(&from, request.chain_id), async {
                        let assets = self
                            .get_assets(GetAssetsParameters::for_chain(fee_payer, request.chain_id))
                            .await
                            .map_err(RelayError::internal)?;
                        request.capabilities.meta.fee_token = Some(
                            assets.find_best_fee_token(&chain, &self.inner.price_oracle).await,
                        );
                        Ok(())
                    })?;
                Some(status)
            } else {
                Some(self.delegation_status(&from, request.chain_id).await?)
            }
        } else {
            None
        };

        // Generate all requested calls.
        request.calls = self.generate_calls(&request)?;

        // Get next available nonce for DEFAULT_SEQUENCE_KEY
        let nonce =
            request.get_nonce(delegation_status.as_ref(), &provider, &self.inner.storage).await?;

        // If we're dealing with a PreCall do not estimate
        let (asset_diff, context, key, fee_payer_digest) = if request.capabilities.pre_call {
            let call = SignedCall {
                eoa: request.from.unwrap_or_default(),
                executionData: request.calls.abi_encode().into(),
                nonce,
                signature: Bytes::new(),
            };

            (
                AssetDiffResponse::default(),
                PrepareCallsContext::with_precall(PreCallContext {
                    call,
                    chain_id: request.chain_id,
                }),
                request.key.clone(),
                None,
            )
        } else {
            // Regular flow - sender and delegation status are required
            let Some(ref delegation_status) = delegation_status else {
                // delegation_status is None, only if we haven't received a from in the parameters
                return Err(IntentError::MissingSender.into());
            };

            let eoa = request.from.ok_or(IntentError::MissingSender)?;
            let identity = IdentityParameters::new(request.key.as_ref(), eoa);
            let key_metadata =
                metadata_entries(&request.capabilities.authorize_keys).map_err(RelayError::from)?;

            let (mut asset_diffs, mut quotes) = self
                .build_quotes(&request, &identity, nonce, delegation_status, caller, true)
                .await?;
            quotes.key_metadata = key_metadata.clone();

            // A zero payment with no fee payer means the policy sponsored these quotes. The
            // subject goes under the quote signature here, where the decision was made, so the
            // send books the same one whatever credentials it arrives with.
            let sponsored = request.capabilities.meta.fee_payer.is_none()
                && quotes.quotes.iter().any(|q| q.intent.total_payment_max_amount().is_zero());
            // why: each cost chain's own policy names its subject, which the hold below and the
            // booking at landing both read.
            (quotes.quota_subject, quotes.chain_quota_subjects) = sponsored
                .then(|| {
                    self.inner.sponsorship.quote_subjects(
                        identity.root_eoa,
                        caller.user_id,
                        caller.agent,
                        request.chain_id,
                        quotes.quotes.iter().map(|q| q.chain_id),
                    )
                })
                .flatten()
                .map(|(main, per_chain)| (Some(main), per_chain))
                .unwrap_or_default();

            // Only now is the cost known. A quote that does not fit is offered to the user to
            // pay, the same as one the policy refused. One that can never be sent holds nothing.
            if quotes.quota_subject.is_some()
                && !quotes.quotes.iter().any(|q| q.has_deficits())
                && !delegation_status.is_unknown()
                && !self
                    .inner
                    .sponsorship
                    .hold(
                        quotes.digest(),
                        quotes
                            .quotes
                            .iter()
                            .filter(|q| q.intent.total_payment_max_amount().is_zero())
                            .filter_map(|q| {
                                let subject = quotes.quota_subject_on(q.chain_id)?.clone();
                                let cost = SponsoredCost {
                                    chain_id: q.chain_id,
                                    gas_limit: q.tx_gas,
                                    max_fee_per_gas: q.native_fee_estimate.max_fee_per_gas,
                                    expected: q.expected_cost,
                                };
                                Some((subject, cost))
                            }),
                        false,
                        DateTime::<Utc>::from(quotes.ttl) + SPONSORSHIP_HOLD_MARGIN,
                    )
                    .await?
            {
                (asset_diffs, quotes) = self
                    .build_quotes(&request, &identity, nonce, delegation_status, caller, false)
                    .await?;
                quotes.key_metadata = key_metadata;
            }

            // Compute EIP-712 digest for fee_payer quote if present
            let fee_payer_digest = quotes
                .fee_payer_quote
                .as_ref()
                .map(|fp_quote| {
                    fp_quote.intent.compute_eip712_data(
                        self.contracts().get_versioned_orchestrator(fp_quote.orchestrator)?,
                        fp_quote.chain_id,
                    )
                })
                .transpose()?
                .map(|(digest, _)| digest);

            let sig = self
                .inner
                .quote_signer
                .sign_hash(&quotes.digest())
                .await
                .map_err(|err| RelayError::InternalError(err.into()))?;

            (
                asset_diffs,
                PrepareCallsContext::with_quotes(quotes.into_signed(sig)),
                identity.key.into_stored_key(),
                fee_payer_digest,
            )
        };

        // Calculate the digest and check if ERC1271 wrapping is needed in parallel
        let ((mut digest, typed_data), should_wrap_erc1271) = tokio::try_join!(
            async {
                context
                    .compute_signing_digest(
                        delegation_status.as_ref().and_then(|s| s.stored_account()),
                        self.contracts(),
                        &provider,
                    )
                    .await
            },
            self.should_erc1271_wrap(&request, &delegation_status, &provider)
        )?;

        // Wrap digest for ERC1271 validation if needed
        if let Some(key_address) = should_wrap_erc1271 {
            digest = Account::new(key_address, provider.clone()).digest_erc1271(digest);
        }

        let response = PrepareCallsResponse {
            context,
            digest,
            typed_data,
            capabilities: PrepareCallsResponseCapabilities {
                authorize_keys: request
                    .capabilities
                    .authorize_keys
                    .into_iter()
                    .map(|key| key.into_response())
                    .collect::<Vec<_>>(),
                revoke_keys: request.capabilities.revoke_keys,
                fee_payer_digest: request
                    .capabilities
                    .meta
                    .fee_payer
                    .map(|_| fee_payer_digest.unwrap_or(digest)),
                asset_diff,
            },
            key,
            signature: Bytes::new(),
        }
        .with_signature(&self.inner.quote_signer)
        .await
        .map_err(RelayError::InternalError)?;

        Ok(response)
    }

    /// Generates a list of chain and amounts that fund a target chain operation.
    ///
    /// # Returns
    ///
    /// Returns `None` if there were not enough funds across all chains.
    ///
    /// Returns `Some(vec![])` if the destination chain does not require any funding from other
    /// chains.
    #[expect(clippy::too_many_arguments)]
    #[instrument(skip(self, identity, assets))]
    async fn source_funds(
        &self,
        identity: &IdentityParameters,
        assets: &GetAssetsResponse,
        destination_chain_id: ChainId,
        destination_orchestrator: Address,
        requested_assets: Vec<(AddressOrNative, U256)>,
        total_leaves: usize,
        destination_fee_token: Option<Address>,
        is_sponsored: bool,
    ) -> Result<Option<Vec<FundSource>>, RelayError> {
        let mut remaining = HashMap::new();

        for (asset, amount) in &requested_assets {
            let existing_balance = assets
                .asset_on_chain(destination_chain_id, *asset)
                .map(|asset| asset.balance)
                .unwrap_or_default();

            let remaining_amount = amount.saturating_sub(existing_balance);

            if remaining_amount.is_zero() {
                continue;
            }

            remaining.insert(asset, remaining_amount);
        }

        if remaining.is_empty() {
            return Ok(Some(vec![]));
        }

        // collect mapping from chain to all non-zero balances on it.
        let sources = assets
            .0
            .iter()
            .filter(|(chain, _)| **chain != destination_chain_id)
            .filter(|(chain, _)| {
                // If destination_fee_token is specified, only include chains where we can map it
                destination_fee_token.is_none_or(|fee_token| {
                    self.inner
                        .chains
                        .map_interop_asset(destination_chain_id, **chain, fee_token)
                        .is_some()
                })
            })
            .flat_map(|(chain, assets)| assets.iter().map(|asset| (*chain, asset)))
            .fold(HashMap::new(), |mut acc, (chain, asset)| {
                let Some(on_dst) = self
                    .inner
                    .chains
                    .map_interop_asset(chain, destination_chain_id, asset.address.address())
                    .map(|a| a.address)
                else {
                    return acc;
                };

                if !requested_assets.iter().any(|(requested, _)| requested.address() == on_dst) {
                    return acc;
                }

                if asset.balance.is_zero() {
                    return acc;
                }

                acc.entry(chain).or_insert_with(Vec::new).push((asset.address, asset.balance));
                acc
            });

        // Simulate funding intents in parallel, preserving the order
        let mut funding_intents = sources
            .into_iter()
            // sort balances by value on destination chain. we sort in descending order to ensure
            // that we try chains with the highest balance first
            //
            // todo: find a better way to do this. right now this only works well for single asset
            // case.
            .sorted_unstable_by_key(|(chain, assets)| {
                let balances = requested_assets
                    .iter()
                    .map(|(asset, _)| {
                        let Some(mapped) = self.inner.chains.map_interop_asset(
                            destination_chain_id,
                            *chain,
                            asset.address(),
                        ) else {
                            return U256::ZERO;
                        };

                        let Some(dst_decimals) = self
                            .inner
                            .chains
                            .asset(destination_chain_id, mapped.address)
                            .map(|(_, desc)| desc.decimals)
                        else {
                            return U256::ZERO;
                        };

                        let balance = assets
                            .iter()
                            .find(|(asset, _)| asset.address() == mapped.address)
                            .map(|(_, balance)| *balance)
                            .unwrap_or_default();

                        adjust_balance_for_decimals(balance, mapped.decimals, dst_decimals)
                    })
                    .collect::<Vec<_>>();

                cmp::Reverse(balances)
            })
            .map(|(chain, balances)| async move {
                let fee_token = destination_fee_token
                    .and_then(|destination_fee_token| {
                        // Safe to unwrap: we filtered out chains where this mapping doesn't exist
                        // in the sources filter above
                        self.inner
                            .chains
                            .map_interop_asset(destination_chain_id, chain, destination_fee_token)
                            .map(|mapped| mapped.address)
                    })
                    // todo: this might not work well for multi asset case.
                    .unwrap_or_else(|| balances.first().unwrap().0.address());
                // we simulate escrowing the smallest unit of the asset to get a sense of the fees
                let funding_context = FundingIntentContext {
                    eoa: identity.root_eoa,
                    chain_id: chain,
                    assets: balances.iter().map(|(asset, _)| (*asset, U256::from(1))).collect(),
                    fee_token,
                    // note(onbjerg): it doesn't matter what the output intent digest is for
                    // simulation, as long as it's not zero. otherwise, the gas
                    // costs will differ a lot.
                    output_intent_digest: B256::with_last_byte(1),
                    output_chain_id: destination_chain_id,
                    output_orchestrator: destination_orchestrator,
                };
                let escrow_cost = self
                    .simulate_funding_intent(
                        funding_context,
                        identity,
                        MerkleLeafInfo { total: total_leaves, index: 0 },
                        None,
                    )
                    .await?
                    .1
                    .intent
                    .total_payment_max_amount();

                Result::<_, RelayError>::Ok((chain, balances, fee_token, escrow_cost))
            })
            .collect::<FuturesOrdered<_>>();

        let mut plan = Vec::new();
        while let Some((chain, balances, fee_token, escrow_cost)) =
            funding_intents.next().await.transpose()?
        {
            let mut taken_assets = Vec::new();

            remaining.retain(|asset, remaining| {
                let Some(mapped) = self.inner.chains.map_interop_asset(
                    destination_chain_id,
                    chain,
                    asset.address(),
                ) else {
                    return true;
                };

                let Some((_, balance)) =
                    balances.iter().find(|(asset, _)| asset.address() == mapped.address)
                else {
                    return true;
                };

                let Some(dst_decimals) = self
                    .inner
                    .chains
                    .asset(destination_chain_id, mapped.address)
                    .map(|(_, desc)| desc.decimals)
                else {
                    return true;
                };

                // Calculate the maximum amount we can bridge to destination
                // If fees are sponsored by a fee_payer, don't subtract escrow_cost
                let max_take = adjust_balance_for_decimals(
                    if !is_sponsored && fee_token == mapped.address {
                        (*balance).saturating_sub(escrow_cost)
                    } else {
                        *balance
                    },
                    mapped.decimals,
                    dst_decimals,
                );

                if max_take.is_zero() {
                    return true;
                }

                let take = (*remaining).min(max_take);

                // Convert the amount back to the source chain asset decimals
                let amount_source =
                    adjust_balance_for_decimals(take, dst_decimals, mapped.decimals);

                *remaining -= take;

                taken_assets.push(SourcedAsset {
                    address_source: mapped.address,
                    address_destination: asset.address(),
                    amount_source,
                    amount_destination: take,
                });

                !remaining.is_zero()
            });

            if !taken_assets.is_empty() {
                plan.push(FundSource {
                    chain_id: chain,
                    assets: taken_assets,
                    fee_token,
                    cost: escrow_cost,
                });
            }

            if remaining.is_empty() {
                break;
            }
        }

        if remaining.is_empty() {
            return Ok(Some(plan));
        }

        Ok(None)
    }

    /// Determine quote strategy based on asset availability across chains.
    ///
    /// The inner algorithm is as follows:
    ///
    /// - Simulate the intent for the destination chain as if it was a single chain intent.
    /// - If there are enough funds on the destination chain, return a single chain quote.
    /// - Otherwise, try to fund the destination chain with assets from other chains.
    /// - Since the output intent was simulated as a single chain intent, the fees are guaranteed to
    ///   be off, so we simulate it again as a multi-chain intent, with the funds we sourced.
    /// - Since simulating it as a multichain intent raises the fees, we need to source funds again;
    ///   we continue this process a number of times, until `balance + funding - required_assets -
    ///   fee >= 0`.
    #[instrument(skip(self, request, delegation_status, caller), fields(chain_id = request.chain_id))]
    async fn build_quotes(
        &self,
        request: &PrepareCallsParameters,
        identity: &IdentityParameters,
        nonce: U256,
        delegation_status: &DelegationStatus,
        caller: Caller<'_>,
        sponsorable: bool,
    ) -> RpcResult<(AssetDiffResponse, Quotes)> {
        // Gas-sponsorship decision (Model A), evaluated once and applied to BOTH
        // the single-chain and multichain-funded paths below: when the policy
        // approves and the client supplied no fee_payer, the user's fee is zeroed
        // and the relay funder pays the on-chain gas.
        let quota_user =
            self.inner.sponsorship.quota_user(caller.user_id, caller.agent, request.chain_id);
        let sponsored = sponsorable
            && request.capabilities.meta.fee_payer.is_none()
            && self
                .inner
                .sponsorship
                .is_sponsored(
                    identity.root_eoa,
                    quota_user.as_deref(),
                    &request.calls,
                    request.chain_id,
                )
                .await?;
        if sponsored && caller.wallets.is_some_and(|wallets| !wallets.permits(identity.root_eoa)) {
            return Err(RelayError::AddressNotInToken { eoa: identity.root_eoa }.into());
        }

        let requested_with_balances = if !request.capabilities.required_funds.is_empty() {
            let requested_balances = self
                .get_assets(GetAssetsParameters::for_assets_on_chains(
                    identity.root_eoa,
                    HashMap::from([(
                        request.chain_id,
                        request
                            .capabilities
                            .required_funds
                            .iter()
                            .map(|requested_asset| requested_asset.address)
                            .collect(),
                    )]),
                ))
                .await?;

            request
                .capabilities
                .required_funds
                .iter()
                .map(|requested_asset| {
                    (
                        *requested_asset,
                        requested_balances
                            .balance_on_chain(request.chain_id, requested_asset.address.into()),
                    )
                })
                .collect()
        } else {
            vec![]
        };

        let (requested_with_balance, single_chain_quote) = if requested_with_balances
            .iter()
            .any(|(requested, balance)| requested.value > *balance)
        {
            // If requested assets are specified explicitly and we know that balance is not
            // enough, we can proceed to multichain estimation.
            (requested_with_balances, None)
        } else {
            // Otherwise, we try to simulate intent as single chain first.
            let mut quote_result = self
                .build_single_chain_quote(
                    request,
                    identity,
                    delegation_status,
                    nonce,
                    true,
                    sponsored,
                )
                .await?;

            // Relay-side gas sponsorship (Model A): zero the user's fee and drop the
            // fee-token deficit so this stays a clean single-chain intent. The relay's
            // funder pays the on-chain gas; usage is recorded post-receipt (see
            // transactions::signer). If the user also lacks the send asset, the fee-token
            // deficit is already cleared here so only the send asset is sourced below, and
            // the multichain output intent is re-zeroed after re-simulation.
            if sponsored && let Some(quote) = quote_result.1.quotes.first_mut() {
                quote
                    .asset_deficits
                    .remove_fee_amount(quote.intent.payment_token(), quote.fee_token_deficit);
                quote.fee_token_deficit = U256::ZERO;
                quote.intent = quote
                    .intent
                    .clone()
                    .with_payer(Address::ZERO)
                    .with_total_payment_max_amount(U256::ZERO);
            }

            // Exit early if this is an unknown account.
            if delegation_status.is_unknown() {
                return Ok(quote_result);
            }

            // It should never happen that we do not have a quote from this simulation, but
            // to avoid outright crashing we just throw an internal
            // error.
            let quote = quote_result.1.quotes.first().ok_or_else(|| {
                RelayError::InternalError(eyre::eyre!("no quote after simulation"))
            })?;

            // If we could successfuly simulate the intent without any deficits, then we can
            // just do this single chain instead.
            // Exception: if fee_payer is set and has a deficit, create interop bundle for
            // cross-chain fee payment
            if quote.asset_deficits.is_empty() {
                // Check if this is a cross-chain fee payer case
                if !quote.fee_token_deficit.is_zero() && !quote.intent.payer().is_zero() {
                    let (fee_payer_asset_diffs, fee_payer_quote) = self
                        .build_fee_payer_quote(
                            std::slice::from_ref(quote),
                            quote.intent.payer(),
                            request.capabilities.meta.fee_token.unwrap_or_default(),
                        )
                        .await?
                        .ok_or_else(|| {
                            QuoteError::InsufficientFeePayerBalance(quote.intent.payer())
                        })?;
                    debug!(
                        eoa = %identity.root_eoa,
                        chain_id = %request.chain_id,
                        fee_payer = %quote.intent.payer(),
                        fee_deficit = %quote.fee_token_deficit,
                        "Creating interop bundle for cross-chain fee payer"
                    );

                    // Return quotes with fee_payer quote attached
                    let (mut all_asset_diffs, mut quotes) = quote_result;
                    all_asset_diffs.merge(fee_payer_quote.chain_id, fee_payer_asset_diffs);
                    quotes.fee_payer_quote = Some(fee_payer_quote);

                    // Replace user intent to not include payer and payment amount, since it's payed
                    // by the fee_payer in another chain.
                    quotes.quotes[0].intent = quotes.quotes[0]
                        .intent
                        .clone()
                        .with_payer(Address::ZERO)
                        .with_total_payment_max_amount(U256::ZERO);
                    quotes.quotes[0].fee_token_deficit = U256::ZERO;

                    return Ok((all_asset_diffs, quotes));
                }

                debug!(
                    eoa = %identity.root_eoa,
                    chain_id = %request.chain_id,
                    fee = %quote.intent.total_payment_max_amount(),
                    "Falling back to single chain for intent"
                );

                return Ok(quote_result);
            }

            let mut deficits = quote.asset_deficits.0.clone();
            // Exclude the feeTokenDeficit from the deficit, we are handling it separately.
            // Only do this if there's no fee_payer, since fee_token_deficit is excluded.
            if request.capabilities.meta.fee_payer.is_none() {
                deficits.retain_mut(|deficit| {
                    if Some(deficit.address.unwrap_or_default())
                        != request.capabilities.meta.fee_token
                    {
                        return true;
                    }

                    deficit.required =
                        deficit.required.saturating_sub(quote.intent.total_payment_max_amount());
                    deficit.deficit = deficit.deficit.saturating_sub(quote.fee_token_deficit);

                    // If the only deficit is the fee token deficit, we can keep it and handle
                    // it as an interop intent requiring zero of the feeToken plus the fee.
                    if deficit.deficit.is_zero() && quote.asset_deficits.0.len() == 1 {
                        true
                    } else {
                        !deficit.deficit.is_zero()
                    }
                });
            }

            let mut requested_assets = Vec::new();

            for deficit in &deficits {
                // If interop is not enabled or not supported for the requested asset, we can't
                // proceed and should return quote with deficits.
                if self.inner.chains.interop().is_none()
                    || self
                        .inner
                        .chains
                        .interop_asset(request.chain_id, deficit.address.unwrap_or_default())
                        .is_none()
                {
                    return Ok(quote_result);
                }

                requested_assets.push((
                    RequiredAsset {
                        address: deficit.address.unwrap_or_default(),
                        value: deficit.required,
                    },
                    deficit.required.saturating_sub(deficit.deficit),
                ));
            }

            (requested_assets, Some(quote_result))
        };

        let fee_token = request.capabilities.meta.fee_token.unwrap_or_default();

        // Fetch funder's requested asset and fee token balances on destination chain
        let funder_assets = self
            .get_assets(GetAssetsParameters::for_assets_on_chains(
                self.contracts().funder(),
                HashMap::from([(
                    request.chain_id,
                    requested_with_balance
                        .iter()
                        .map(|asset| asset.0.address)
                        .chain(std::iter::once(fee_token))
                        .collect::<HashSet<_>>()
                        .into_iter()
                        .collect(),
                )]),
            ))
            .await?;

        let needed_funds = requested_with_balance
            .iter()
            .map(|(requested, balance)| {
                (requested.address, requested.value.saturating_sub(*balance))
            })
            .collect::<Vec<_>>();

        // Check if funder has sufficient liquidity for the requested asset
        for (asset, needed_funds) in &needed_funds {
            let funder_balance = funder_assets.balance_on_chain(request.chain_id, (*asset).into());

            if funder_balance < *needed_funds {
                return Err(QuoteError::InsufficientLiquidity.into());
            }
        }

        // At this point, we can assume that `requested_funds` are enough for intent to succeed
        // without the fees. Now we need to find a way to source the funds plus the fees.
        //
        // Simulate the output intent first to get the fees required to execute it.
        //
        // Note: We execute it as a multichain output, but without fund sources. The assumption here
        // is that the simulator will transfer the requested assets.
        let request_for_multichain = if request.capabilities.meta.fee_payer.is_some() {
            // We execute without the interop request without a fee payer, even when specified,
            // because its payment will be done in its own quote/intent preceding the interop
            // bundle.
            request.without_fee_payer()
        } else {
            request.clone()
        };

        let (_, mut output_quote) = self
            .build_intent(
                &request_for_multichain,
                identity,
                delegation_status,
                nonce,
                IntentKind::MultiOutput {
                    leaf_index: 1,
                    fund_transfers: needed_funds,
                    settler_context: Vec::<ChainId>::new().abi_encode().into(),
                },
                false,
            )
            .await?;

        // ensure interop has been configured, before proceeding
        self.inner.chains.interop().ok_or(QuoteError::MultichainDisabled)?;

        // ensure the requested asset is supported for interop
        for (asset, _) in &requested_with_balance {
            self.inner.chains.interop_asset(request.chain_id, asset.address).ok_or(
                RelayError::UnsupportedAsset { chain: request.chain_id, asset: asset.address },
            )?;
        }

        // Get interop assets for the requested assets on source chains.
        let mut interop_assets = HashMap::new();
        for (asset, _) in &requested_with_balance {
            for (chain, asset) in
                self.inner.chains.map_interop_assets_per_chain(request.chain_id, asset.address)
            {
                interop_assets.entry(chain).or_insert_with(Vec::new).push(asset.address);
            }
        }

        // Include the fee token into the filter if we will need to source the fee from the user as
        // well. Skip when sponsored: the relay funder pays the fee, so it is never sourced from
        // the user's other chains.
        if request.capabilities.meta.fee_payer.is_none()
            && !sponsored
            && !output_quote.fee_token_deficit.is_zero()
            && !requested_with_balance.iter().any(|(asset, _)| asset.address == fee_token)
        {
            for (chain, asset) in
                self.inner.chains.map_interop_assets_per_chain(request.chain_id, fee_token)
            {
                interop_assets.entry(chain).or_default().push(asset.address);
            }
        }

        // Fetch assets on the source chains.
        let assets = self
            .get_assets(GetAssetsParameters::for_assets_on_chains(
                identity.root_eoa,
                interop_assets,
            ))
            .await?;

        // We have to source funds from other chains. Since we estimated the output fees as if it
        // was a single chain intent, we now have to build an estimate the multichain intent to get
        // the true fees. After this, we do one more pass of finding funds on other chains.
        //
        // The issue here is that if we send even 1 unit too little of the fees required to execute
        // the output intent, it will revert because of us, and we won't be able to claim
        // the input funds, and we know for sure that validating a single chain intent !=
        // validating a multichain intent.
        //
        // Since the cost of validating a multichain intent is proportional to the size of the
        // merkle tree, we find funds in a loop until `balance + funds - required_assets - fee >=
        // 0`.
        //
        // We constrain this to three attempts.
        let mut num_funding_chains = 1;
        for _ in 0..3 {
            // Figure out what chains to pull funds from, if any. This will pull the funds the user
            // requested from chains, minus the cost of transferring those funds out of the
            // respective chains.
            debug!(
                eoa = %identity.root_eoa,
                chain_id = %request.chain_id,
                ?requested_with_balance,
                %fee_token,
                fee = %output_quote.intent.total_payment_max_amount(),
                "Trying to source funds"
            );
            let mut requested_funds: Vec<(AddressOrNative, U256)> = requested_with_balance
                .iter()
                .map(|(asset, _)| (asset.address.into(), asset.value))
                .collect::<Vec<_>>();

            // If the user is the one paying for fees, we need to add that fee cost to the requested
            // funds request. Skip when sponsored: the relay funder covers the fee, so it is not
            // sourced from the user.
            if request.capabilities.meta.fee_payer.is_none() && !sponsored {
                if let Some(entry) =
                    requested_funds.iter_mut().find(|(address, _)| address.address() == fee_token)
                {
                    entry.1 += output_quote.intent.total_payment_max_amount();
                } else if !output_quote.fee_token_deficit.is_zero() {
                    requested_funds
                        .push((fee_token.into(), output_quote.intent.total_payment_max_amount()));
                }
            }

            let Some(funding_chains) = self
                .source_funds(
                    identity,
                    &assets,
                    request.chain_id,
                    output_quote.orchestrator,
                    requested_funds.clone(),
                    num_funding_chains + 1,
                    // If fee_payer is specified, use the chosen fee_token
                    //
                    // CAREFUL: build_fee_payer_quote depends on the following fee_token being the
                    // same across chains for now.
                    // TODO: instead, just use any and then calculate total fee on fee_token
                    // through the usd sum.
                    request.capabilities.meta.fee_payer.and(Some(fee_token)),
                    // Fees are sponsored if fee_payer is present
                    request.capabilities.meta.fee_payer.is_some(),
                )
                .await?
            else {
                // We don't have enough funds across all chains, so we revert back to single chain
                // to produce a quote with a `feeTokenDeficit`.
                //
                // A more robust solution here is returning a `Result<Vec<FundSource>, Deficit>`
                // where the error specifies how much we have across all chains, and
                // we use that to produce the deficit, as the single chain
                // `feeTokenDeficit` is a bit misleading.
                let Some(quote) = single_chain_quote else {
                    return self
                        .build_single_chain_quote(
                            request,
                            identity,
                            delegation_status,
                            nonce,
                            true,
                            false,
                        )
                        .await
                        .map_err(Into::into);
                };
                return Ok(quote);
            };

            num_funding_chains = funding_chains.len();
            let input_chain_ids: Vec<ChainId> = funding_chains.iter().map(|s| s.chain_id).collect();
            let interop = self.inner.chains.interop().ok_or(QuoteError::MultichainDisabled)?;

            debug!(
                eoa = %identity.root_eoa,
                chain_id = %request.chain_id,
                ?requested_funds,
                %fee_token,
                fee = %output_quote.intent.total_payment_max_amount(),
                ?input_chain_ids,
                "Found potential fund sources"
            );

            // Encode the input chain IDs for the settler context
            let settler_context =
                interop.encode_settler_context(input_chain_ids).map_err(RelayError::from)?;

            let fund_transfers = funding_chains
                .iter()
                .flat_map(|source| source.assets.iter())
                .fold(HashMap::new(), |mut acc, asset| {
                    *acc.entry(asset.address_destination).or_insert(U256::ZERO) +=
                        asset.amount_destination;
                    acc
                })
                .into_iter()
                .collect::<Vec<_>>();

            // `sourced_funds` now also potentially includes fees if paid by the user, so make sure
            // the funder has enough balance to transfer.
            for (token, amount) in &fund_transfers {
                let funder_balance_on_dst =
                    funder_assets.balance_on_chain(request.chain_id, (*token).into());
                if funder_balance_on_dst < *amount {
                    return Err(QuoteError::InsufficientLiquidity.into());
                }
            }

            let (output_asset_diffs, new_quote) = self
                .build_intent(
                    &request_for_multichain,
                    identity,
                    delegation_status,
                    nonce,
                    IntentKind::MultiOutput {
                        leaf_index: num_funding_chains,
                        fund_transfers,
                        settler_context,
                    },
                    false,
                )
                .await?;
            output_quote = new_quote;

            // Multichain-funded sponsorship (Model A): the re-simulated output intent
            // re-added the fee, so zero it here. Combined with excluding the fee from the
            // sourced funds above, only the send asset is pulled from the user's other
            // chains; the relay funder pays the on-chain gas. Zeroing the fee-token
            // deficit also satisfies the fee-covered exit condition below, so we settle
            // the funding intents against the zeroed output intent.
            if sponsored {
                output_quote.asset_deficits.remove_fee_amount(
                    output_quote.intent.payment_token(),
                    output_quote.fee_token_deficit,
                );
                output_quote.fee_token_deficit = U256::ZERO;
                output_quote.intent = output_quote
                    .intent
                    .clone()
                    .with_payer(Address::ZERO)
                    .with_total_payment_max_amount(U256::ZERO);
            }

            // If the existing balance on the destination chain, plus any funds we've sourced, minus
            // the requested amount of funds (and the fee if the requested asset is also the fee
            // token) is 0 or more, we're done.
            //
            // If `balance + sourced_funds - requested_funds - fee?` is `0`, then we've sourced
            // exactly the amount we need. If it's more, then we're overfunding a bit, which is not
            // the worst scenario, but ideally we get as close to 0 as possible.
            if output_quote.fee_token_deficit.is_zero()
                || request.capabilities.meta.fee_payer.is_some()
            {
                // Compute EIP-712 digest (settlement_id)
                let (output_intent_digest, _) = output_quote.intent.compute_eip712_data(
                    self.contracts().get_versioned_orchestrator(output_quote.orchestrator)?,
                    output_quote.chain_id,
                )?;

                let funding_intents = try_join_all(funding_chains.iter().enumerate().map(
                    async |(leaf_index, source)| {
                        self.simulate_funding_intent(
                            FundingIntentContext {
                                eoa: identity.root_eoa,
                                chain_id: source.chain_id,
                                assets: source
                                    .assets
                                    .iter()
                                    .map(|asset| (asset.address_source.into(), asset.amount_source))
                                    .collect(),
                                fee_token: source.fee_token,
                                output_intent_digest,
                                output_chain_id: request.chain_id,
                                output_orchestrator: output_quote.orchestrator,
                            },
                            identity,
                            MerkleLeafInfo { total: num_funding_chains + 1, index: leaf_index },
                            // we override the fees here to avoid re-estimating. if we
                            // re-estimate, we might end up with
                            // a higher fee, which will invalidate the entire call.
                            Some(source.cost),
                        )
                        .await
                    },
                ))
                .await?;

                // Collect all quotes and build aggregated asset diff response
                let mut all_quotes = Vec::with_capacity(funding_intents.len() + 1);
                let mut all_asset_diffs = AssetDiffResponse::default();

                // Process source chains
                for (asset_diff, quote) in funding_intents {
                    all_asset_diffs.push(quote.chain_id, asset_diff);
                    all_quotes.push(quote);
                }

                // Add output chain
                all_quotes.push(output_quote);
                all_asset_diffs.push(request.chain_id, output_asset_diffs);

                // Handle fee_payer if specified
                let fee_payer_quote = if let Some(fee_payer) = request.capabilities.meta.fee_payer {
                    let (fee_payer_asset_diffs, fee_payer_quote) = self
                        .build_fee_payer_quote(&all_quotes, fee_payer, fee_token)
                        .await?
                        .ok_or(QuoteError::InsufficientFeePayerBalance(fee_payer))?;

                    all_asset_diffs.merge(fee_payer_quote.chain_id, fee_payer_asset_diffs);

                    // Set all user quotes to have zero payment, since fee_payer will sponsor them
                    for quote in &mut all_quotes {
                        quote.intent =
                            quote.intent.clone().with_total_payment_max_amount(U256::ZERO);

                        // We simulated as if the the user would pay it, so we need to clear any
                        // deficit here.
                        quote.asset_deficits.remove_fee_amount(
                            quote.intent.payment_token(),
                            quote.fee_token_deficit,
                        );
                        quote.fee_token_deficit = U256::ZERO;
                    }

                    Some(fee_payer_quote)
                } else {
                    None
                };

                return Ok((
                    all_asset_diffs,
                    Quotes {
                        quotes: all_quotes,
                        ttl: SystemTime::now()
                            .checked_add(self.inner.quote_config.ttl)
                            .expect("should never overflow"),
                        // todo(onbjerg): a little silly that we have to set this to `None`, then
                        // call `with_merke_payload`. we should consider
                        // smth like Quotes::new(quotes, ttl).with_merkle_payload(..) or
                        // Quotes::multichain(quotes, ttl, root)
                        multi_chain_root: None,
                        fee_payer_quote,
                        key_metadata: Vec::new(),
                        quota_subject: None,
                        chain_quota_subjects: Default::default(),
                    }
                    .with_merkle_payload(self.contracts())?,
                ));
            }
        }

        Err(RelayError::InternalError(eyre::eyre!(
            "exhausted max attempts at estimating multichain action"
        ))
        .into())
    }

    #[instrument(skip_all)]
    async fn simulate_funding_intent(
        &self,
        funding_context: FundingIntentContext,
        identity: &IdentityParameters,
        leaf_info: MerkleLeafInfo,
        fee: Option<U256>,
    ) -> Result<(ChainAssetDiffs, Quote), RelayError> {
        let fee = fee.map(|fee| (funding_context.fee_token, fee));

        let request = self.build_funding_intent(funding_context, identity.key.clone())?;

        let delegation_status =
            self.delegation_status(&identity.root_eoa, request.chain_id).await?;

        let nonce = request
            .get_nonce(
                Some(&delegation_status),
                &self.provider(request.chain_id)?,
                &self.inner.storage,
            )
            .await?;

        self.build_intent(
            &request,
            identity,
            &delegation_status,
            nonce,
            IntentKind::MultiInput { leaf_info, fee },
            false,
        )
        .await
    }

    /// Build a single-chain quote
    #[instrument(skip_all)]
    async fn build_single_chain_quote(
        &self,
        request: &PrepareCallsParameters,
        identity: &IdentityParameters,
        delegation_status: &DelegationStatus,
        nonce: U256,
        calculate_asset_deficits: bool,
        sponsored: bool,
    ) -> Result<(AssetDiffResponse, Quotes), RelayError> {
        let (asset_diffs, quote) = self
            .build_intent(
                request,
                identity,
                delegation_status,
                nonce,
                IntentKind::Single { sponsored },
                calculate_asset_deficits,
            )
            .await?;

        Ok((
            AssetDiffResponse::new(request.chain_id, asset_diffs),
            Quotes {
                quotes: vec![quote],
                ttl: SystemTime::now()
                    .checked_add(self.inner.quote_config.ttl)
                    .expect("should never overflow"),
                multi_chain_root: None,
                fee_payer_quote: None,
                key_metadata: Vec::new(),
                quota_subject: None,
                chain_quota_subjects: Default::default(),
            },
        ))
    }

    /// Handle single-chain send intent
    async fn send_single_chain_intent(
        &self,
        quotes: &SignedQuotes,
        capabilities: SendPreparedCallsCapabilities,
        signature: Bytes,
        bundle_id: BundleId,
    ) -> RpcResult<BundleId> {
        // send intent
        let tx = self
            .prepare_tx(
                bundle_id,
                // safety: we know there is 1 element
                quotes.ty().quotes.first().unwrap().clone(),
                QuoteRole::User,
                capabilities,
                signature,
                quotes
                    .ty()
                    .quotes
                    .first()
                    .and_then(|quote| quotes.ty().quota_subject_on(quote.chain_id))
                    .map(|subject| (subject.clone(), quotes.ty().digest())),
            )
            .await?;

        let span = span!(
            Level::INFO, "send tx",
            otel.kind = ?SpanKind::Producer,
            messaging.system = "pg",
            messaging.destination.name = "tx",
            messaging.operation.name = "send",
            messaging.operation.type = "send",
            messaging.message.id = %tx.id
        );
        self.inner
            .chains
            .ensure_chain(tx.chain_id())?
            .transactions()
            .send_transaction(tx)
            .instrument(span)
            .await?;

        Ok(bundle_id)
    }

    /// Handle multichain send intents
    async fn send_multichain_intents(
        &self,
        mut quotes: SignedQuotes,
        capabilities: SendPreparedCallsCapabilities,
        signature: Bytes,
        bundle_id: BundleId,
    ) -> RpcResult<BundleId> {
        let bundle =
            self.create_interop_bundle(bundle_id, &mut quotes, &capabilities, signature).await?;

        let interop = self.inner.chains.interop().ok_or(QuoteError::MultichainDisabled)?;
        interop.send_bundle(bundle).await?;

        Ok(bundle_id)
    }

    /// Creates a [`InteropBundle`] from signed quotes for multichain transactions.
    async fn create_interop_bundle(
        &self,
        bundle_id: BundleId,
        quotes: &mut SignedQuotes,
        capabilities: &SendPreparedCallsCapabilities,
        signature: Bytes,
    ) -> Result<InteropBundle, RelayError> {
        let mut intents = Intents::new(
            quotes
                .ty()
                .quotes
                .iter()
                .map(|quote| {
                    self.contracts().get_versioned_orchestrator(quote.orchestrator).map(
                        |orchestrator| (quote.intent.clone(), orchestrator.clone(), quote.chain_id),
                    )
                })
                .collect::<Result<_, _>>()?,
        );

        // Create InteropBundle
        let interop = self.inner.chains.interop().ok_or(QuoteError::MultichainDisabled)?;
        let settler_id = interop.settler_id();
        let mut bundle = InteropBundle::new(bundle_id, settler_id);

        // last quote is the output intent
        let dst_idx = quotes.ty().quotes.len() - 1;
        let quotes_digest = quotes.ty().digest();

        let root = intents.root()?;
        let has_many_user_quotes = quotes.ty().quotes.len() > 1;

        let tx_futures = quotes.ty().quotes.iter().enumerate().map(async |(idx, quote)| {
            let signature = if has_many_user_quotes {
                let proof = intents.get_proof_immutable(idx)?;
                (proof, root, &signature).abi_encode_params().into()
            } else {
                signature.clone()
            };

            self.prepare_tx(
                bundle_id,
                quote.clone(),
                QuoteRole::User,
                capabilities.clone(),
                signature,
                quotes
                    .ty()
                    .quota_subject_on(quote.chain_id)
                    .map(|subject| (subject.clone(), quotes_digest)),
            )
            .await
            .map(|tx| (idx, tx))
            .map_err(|e| RelayError::InternalError(e.into()))
        });

        // Append transactions directly to bundle
        for (idx, tx) in try_join_all(tx_futures).await? {
            if idx == dst_idx {
                bundle.append_dst(tx);
            } else {
                bundle.append_src(tx);
            }
        }

        // Extract and build fee_payer transaction if present
        if let Some(fee_payer_quote) = quotes.ty().fee_payer_quote.as_ref() {
            bundle.fee_payer_tx = Some(
                self.prepare_tx(
                    bundle_id,
                    (**fee_payer_quote).clone(),
                    QuoteRole::FeePayer,
                    Default::default(),
                    capabilities.fee_signature.clone(),
                    None,
                )
                .await
                .map_err(|e| RelayError::InternalError(e.into()))?,
            );
        }

        Ok(bundle)
    }

    /// Gets the token price for an asset, only returns a price if it's a fee token and the inner
    /// price fetch is successful
    async fn get_token_price(&self, chain: u64, asset: &AssetFilterItem) -> Option<AssetPrice> {
        let (uid, _) = self.inner.chains.fee_token(chain, asset.address.address())?;
        self.inner.price_oracle.usd_conversion_rate(uid.clone()).await.map(AssetPrice::from_price)
    }

    /// Fetches [`DelegationStatus`] for an EOA on a given chain.
    async fn delegation_status(
        &self,
        eoa: &Address,
        chain: u64,
    ) -> Result<DelegationStatus, RelayError> {
        Account::new(*eoa, self.provider(chain)?).delegation_status(&self.inner.storage).await
    }

    /// Builds a fee payer quote for covering user transaction fees.
    ///
    /// This method finds the best chain where the fee payer has sufficient balance,
    /// creates a transfer intent, and returns the resulting quote.
    async fn build_fee_payer_quote(
        &self,
        all_quotes: &[Quote],
        fee_payer: Address,
        fee_token: Address,
    ) -> RpcResult<Option<(ChainAssetDiffs, Box<Quote>)>> {
        // Find the maximum decimals across all quotes
        let max_decimals = all_quotes.iter().map(|q| q.payment_token_decimals).max().unwrap_or(18);

        // Calculate total user fees by normalizing all payment amounts to max_decimals and summing.
        //
        // Assumes that we are dealing with the same UID in all quotes.
        let total_user_fees: U256 = all_quotes
            .iter()
            .map(|q| {
                let fee = q.intent.total_payment_max_amount();
                let decimals = q.payment_token_decimals;
                adjust_balance_for_decimals(fee, decimals, max_decimals)
            })
            .sum();

        // Get the AssetUid for the fee_token on the last quote's chain
        let last_quote = all_quotes.last().ok_or_else(|| RelayError::internal_msg("no quotes"))?;
        let (fee_token_uid, _) =
            self.inner.chains.fee_token(last_quote.chain_id, fee_token).ok_or(
                RelayError::UnsupportedAsset { chain: last_quote.chain_id, asset: fee_token },
            )?;

        // Find all chains where this asset exists as a fee token, and cache the addresses
        let fee_token_addresses: HashMap<ChainId, Address> = self
            .inner
            .chains
            .chains_iter()
            .filter_map(|chain| {
                let address = self.inner.chains.fee_tokens(chain.id()).and_then(|tokens| {
                    tokens
                        .iter()
                        .find(|(uid, _)| *uid == *fee_token_uid)
                        .map(|(_, desc)| desc.address)
                })?;
                Some((chain.id(), address))
            })
            .collect();

        // Verify all quotes use the same fee token UID
        for quote in &all_quotes[..all_quotes.len().saturating_sub(1)] {
            let expected_address = fee_token_addresses.get(&quote.chain_id).ok_or_else(|| {
                RelayError::UnsupportedAsset {
                    chain: quote.chain_id,
                    asset: quote.intent.payment_token(),
                }
            })?;
            if quote.intent.payment_token() != *expected_address {
                return Err(RelayError::internal_msg(
                    "all quotes must use the same fee token asset UID",
                )
                .into());
            }
        }

        let fee_payer_all_assets = self
            .get_assets(GetAssetsParameters::for_assets_on_chains(
                fee_payer,
                fee_token_addresses
                    .iter()
                    .map(|(chain_id, addr)| (*chain_id, vec![*addr]))
                    .collect(),
            ))
            .await?;

        // Find chain with highest normalized balance that meets the threshold
        let required_balance = total_user_fees.saturating_mul(U256::from(2));
        let source_chain = fee_payer_all_assets
            .0
            .iter()
            .filter_map(|(chain_id, assets)| {
                let fee_token_address = *fee_token_addresses.get(chain_id)?;

                // Find the asset balance for this token on this chain
                let asset = assets.iter().find(|a| a.address.address() == fee_token_address)?;
                let (_, token_desc) = self.inner.chains.fee_token(*chain_id, fee_token_address)?;
                let normalized =
                    adjust_balance_for_decimals(asset.balance, token_desc.decimals, max_decimals);
                (normalized >= required_balance).then_some((*chain_id, normalized))
            })
            .max_by_key(|(_, balance)| *balance)
            .map(|(chain_id, _)| chain_id);

        let Some(source_chain) = source_chain else {
            return Ok(None);
        };

        // Get fee_payer's delegation status on the source chain
        let fee_payer_delegation_status = self.delegation_status(&fee_payer, source_chain).await?;

        // Create identity parameters for fee_payer (use root EOA key for signing)
        let fee_payer_identity = IdentityParameters::new(None, fee_payer);

        // Get the payment recipient from the output quote (last quote in all_quotes)
        let output_quote = all_quotes.last().expect("all_quotes should contain at least one quote");
        let fee_recipient = output_quote.intent.payment_recipient();

        // Get the correct address for the fee_token on the source chain (we already computed this)
        let source_fee_token_address = *fee_token_addresses
            .get(&source_chain)
            .ok_or_else(|| RelayError::Quote(QuoteError::UnsupportedFeeToken(fee_token)))?;

        // Get the chosen chain's decimals and denormalize total_user_fees
        let (_, token_desc) =
            self.inner
                .chains
                .fee_token(source_chain, source_fee_token_address)
                .ok_or_else(|| RelayError::Quote(QuoteError::UnsupportedFeeToken(fee_token)))?;

        // Create a intent for fee_payer with the transfer call
        let fee_payer_request = PrepareCallsParameters {
            chain_id: source_chain,
            calls: vec![Call::transfer_fee(
                source_fee_token_address,
                fee_recipient,
                adjust_balance_for_decimals(total_user_fees, max_decimals, token_desc.decimals),
            )],
            from: Some(fee_payer),
            capabilities: PrepareCallsCapabilities {
                meta: Meta {
                    fee_token: Some(source_fee_token_address),
                    fee_payer: None,
                    nonce: None,
                },
                ..Default::default()
            },
            ..Default::default()
        };

        // Use a random nonce for fee_payer to support concurrent sponsorships
        let fee_payer_nonce = Account::random_nonce();

        // Build the fee_payer intent as a single-chain intent (not part of the merkle tree)
        let (fee_payer_asset_diffs, fee_payer_quote) = self
            .build_intent(
                &fee_payer_request,
                &fee_payer_identity,
                &fee_payer_delegation_status,
                fee_payer_nonce,
                IntentKind::Single { sponsored: false },
                false,
            )
            .await?;

        Ok(Some((fee_payer_asset_diffs, Box::new(fee_payer_quote))))
    }

    async fn check_db_health(&self) -> bool {
        self.inner
            .storage
            .ping()
            .await
            .inspect_err(|err| {
                error!(%err, "Failed to ping database for health check");
            })
            .is_ok()
    }
}

#[async_trait]
impl RelayApiServer for Relay {
    async fn health(&self) -> RpcResult<Health> {
        let chains_ok = try_join_all(self.chains().map(|chain| async {
            chain.provider().get_block_number().await.inspect_err(|err| {
                error!(
                    %err,
                    chain_id=%chain.id(),
                    "Failed to obtain block number for health check",
                );
            })
        }))
        .await
        .is_ok();
        let quote_signer = self.inner.quote_signer.address();

        // why: a signer stuck behind a lost nonce answered "rpc ok" for 76 minutes (ENG-414).
        // Only here, not in `ready`: a deploy must still go live, since a restart is one way out.
        // The signer's own stall check logs which one, once per reading, not once per probe.
        if self.chains().any(|chain| !chain.transactions().stalled_signers().is_empty()) {
            return Err(RelayError::StalledSigner.into());
        }

        if chains_ok && self.check_db_health().await {
            Ok(Health {
                status: "rpc ok".into(),
                version: RELAY_SHORT_VERSION.into(),
                quote_signer,
            })
        } else {
            Err(RelayError::Unhealthy.into())
        }
    }

    async fn live(&self) -> RpcResult<String> {
        Ok("ok".to_string())
    }

    async fn ready(&self) -> RpcResult<String> {
        let (results, is_db_ok) = join!(
            join_all(
                self.chains()
                    .filter(|chain| {
                        chain.chain().named().map(|named| !named.is_testnet()).unwrap_or(true)
                    })
                    .map(async |chain| {
                        chain
                            .provider()
                            .get_block_number()
                            .await
                            .map(|_| chain.id())
                            .map_err(|err| (chain.id(), err))
                    })
            ),
            self.check_db_health()
        );

        let unhealthy_chains = results.iter().filter_map(|r| r.as_ref().err()).collect::<Vec<_>>();

        if unhealthy_chains.is_empty() && is_db_ok {
            Ok("ok".to_string())
        } else {
            for (chain_id, err) in &unhealthy_chains {
                error!(%err, %chain_id, "Chain unhealthy in readiness check");
            }
            Err(RelayError::UnhealthyReport {
                is_db_ok,
                unhealthy_chains: unhealthy_chains.iter().map(|(id, _)| *id).collect(),
            }
            .into())
        }
    }

    async fn get_capabilities(&self, chains: Option<Vec<U64>>) -> RpcResult<RelayCapabilities> {
        let chains = chains
            .map(|vec| vec.into_iter().map(|id| id.to::<u64>()).collect())
            .unwrap_or_else(|| self.inner.chains.chain_ids_iter().copied().collect());
        self.get_capabilities(chains).await
    }

    async fn get_keys(&self, request: GetKeysParameters) -> RpcResult<GetKeysResponse> {
        Ok(Self::get_keys(self, request).await?)
    }

    #[instrument(skip_all)]
    async fn get_assets(&self, mut request: GetAssetsParameters) -> RpcResult<GetAssetsResponse> {
        // If no explicit asset_filter was provided, build it from the other filters, the supported
        // chains and supported fee tokens
        if request.asset_filter.is_empty() {
            // If there is no chain filter provided, just use all chains that the relay supports.
            let chains = if request.chain_filter.is_empty() {
                self.inner.chains.chain_ids_iter().copied().collect()
            } else {
                request.chain_filter
            };

            for chain in chains {
                // If there is no asset type filter provided, just use all assets that the relay
                // supports on this chain.
                let mut items = vec![];

                if request.asset_type_filter.is_empty()
                    || request.asset_type_filter.contains(&AssetType::Native)
                {
                    items.push(AssetFilterItem {
                        address: AddressOrNative::Native,
                        asset_type: AssetType::Native,
                    });
                }

                if (request.asset_type_filter.is_empty()
                    || request.asset_type_filter.contains(&AssetType::ERC20))
                    && let Some(tokens) = self.inner.chains.fee_tokens(chain)
                {
                    for (_, token) in tokens {
                        if token.address == Address::ZERO {
                            continue;
                        }

                        items.push(AssetFilterItem {
                            address: AddressOrNative::Address(token.address),
                            asset_type: AssetType::ERC20,
                        });
                    }
                }

                request.asset_filter.insert(chain, items);
            }
        }

        let chain_details = request.asset_filter.into_iter().map(async |(chain, assets)| {
            let chain_provider = self.provider(chain)?;

            let txs =
                assets.iter().filter(|asset| !asset.asset_type.is_erc721()).map(async |asset| {
                    // get price if this is a fee token
                    let price = self.get_token_price(chain, asset).await;

                    if asset.asset_type.is_native() {
                        let symbol = NamedChain::try_from(chain)
                            .ok()
                            .and_then(|c| c.native_currency_symbol())
                            .map(ToString::to_string);

                        return Ok::<_, RelayError>(Asset7811 {
                            address: AddressOrNative::Native,
                            balance: chain_provider.get_balance(request.account).await?,
                            asset_type: asset.asset_type,
                            metadata: Some(AssetMetadataWithPrice {
                                name: None,
                                symbol,
                                // use a constant 18 for native assets
                                decimals: Some(18),
                                uri: None,
                                fiat: price,
                            }),
                        });
                    }

                    let erc20 = IERC20::new(asset.address.address(), &chain_provider);

                    let (balance, decimals, name, symbol) = chain_provider
                        .multicall()
                        .add(erc20.balanceOf(request.account))
                        .add(erc20.decimals())
                        .add(erc20.name())
                        .add(erc20.symbol())
                        .aggregate()
                        .await?;

                    Ok(Asset7811 {
                        address: asset.address,
                        balance,
                        asset_type: asset.asset_type,
                        metadata: Some(AssetMetadataWithPrice {
                            name: Some(name),
                            symbol: Some(symbol),
                            decimals: Some(decimals),
                            uri: None,
                            fiat: price,
                        }),
                    })
                });

            let assets: Vec<_> = join_all(txs)
                .await
                .into_iter()
                .filter_map(|result| {
                    result.inspect_err(|e| warn!(%chain, error = %e, "Failed to fetch asset")).ok()
                })
                .collect();

            Ok::<_, RelayError>((chain, assets))
        });

        let response: HashMap<_, _> = join_all(chain_details)
            .await
            .into_iter()
            .filter_map(|result| {
                result.inspect_err(|e| warn!(error = %e, "Failed to fetch assets for chain")).ok()
            })
            .collect();

        Ok(GetAssetsResponse(response))
    }

    async fn prepare_calls(
        &self,
        ext: &Extensions,
        request: PrepareCallsParameters,
    ) -> RpcResult<PrepareCallsResponse> {
        tracing::Span::current().record("eth.chain_id", request.chain_id);
        if let Some(fee_payer) = request.capabilities.meta.fee_payer
            && !self.inner.fee_payers.permits(fee_payer)
        {
            return Err(QuoteError::FeePayerNotAllowed(fee_payer).into());
        }
        // Verified by the JWT auth layer (spawn.rs); absent when unauthenticated
        // or when no `auth` config is set, in which case quota falls back to
        // address-mode.
        let caller = Caller {
            user_id: ext.get::<VerifiedSub>().map(|sub| sub.0.as_str()),
            agent: ext.get::<VerifiedAgent>().map(|agent| agent.0.as_str()),
            wallets: ext.get::<TokenWallets>(),
        };
        self.prepare_calls_inner(request, caller).await
    }

    async fn prepare_upgrade_account(
        &self,
        request: PrepareUpgradeAccountParameters,
    ) -> RpcResult<PrepareUpgradeAccountResponse> {
        let chain_id = request.chain_id.unwrap_or_else(|| {
            *self.inner.chains.chain_ids_iter().next().expect("there should be one")
        });
        tracing::Span::current().record("eth.chain_id", chain_id);

        let provider = self.provider(chain_id)?;

        // Generate all calls that will authorize keys and set their permissions
        let key_metadata =
            metadata_entries(&request.capabilities.authorize_keys).map_err(RelayError::from)?;
        let calls = self.authorize_into_calls(request.capabilities.authorize_keys.clone())?;

        // Random sequence key, with a multichain prefix starting at nonce 0.
        let intent_nonce = (MULTICHAIN_NONCE_PREFIX << 240)
            | ((U256::from_be_bytes(B256::random().into()) >> 80) << 64);

        let pre_call = SignedCall {
            eoa: request.address,
            executionData: calls.abi_encode().into(),
            nonce: intent_nonce,
            signature: Bytes::new(),
        };

        let auth_nonce = provider
            .get_transaction_count(request.address)
            .pending()
            .await
            .map_err(RelayError::from)?;

        let authorization =
            Authorization { chain_id: U256::ZERO, address: request.delegation, nonce: auth_nonce };

        // Calculate the eip712 digest that the user will need to sign.
        let (pre_call_digest, typed_data) =
            pre_call.compute_eip712_data(&self.contracts().orchestrator, chain_id)?;

        let digests =
            UpgradeAccountDigests { auth: authorization.signature_hash(), exec: pre_call_digest };

        let response = PrepareUpgradeAccountResponse {
            chain_id,
            context: UpgradeAccountContext {
                chain_id,
                address: request.address,
                authorization,
                pre_call,
                key_metadata,
            },
            digests,
            typed_data,
            capabilities: request.capabilities,
        };

        Ok(response)
    }

    async fn send_prepared_calls(
        &self,
        request: SendPreparedCallsParameters,
    ) -> RpcResult<SendPreparedCallsResponse> {
        let SendPreparedCallsParameters { capabilities, context, signature, key } = request;

        // compute real signature
        let intent_key = key
            .map(IntentKey::StoredKey)
            .or_else(|| {
                // Check if the signature is a normal ECDSA signature, meaning that it was signed by
                // the EOA.
                alloy::primitives::Signature::from_raw(&signature)
                    .is_ok()
                    .then_some(IntentKey::EoaRootKey)
            })
            .ok_or(IntentError::MissingKey)?;

        let key_hash = intent_key.key_hash();
        let signature = intent_key.wrap_signature(signature);

        // broadcasts intents in transactions
        let id = match context {
            PrepareCallsContext::Quote(quotes) => {
                // Validate that if there's a single quote with a payer, a fee signature must be
                // provided
                if let [quote] = quotes.ty().quotes.as_slice()
                    && !quote.intent.payer().is_zero()
                    && capabilities.fee_signature.is_empty()
                {
                    return Err(IntentError::MissingFeeSignature.into());
                }

                if let Some(quote) = quotes.ty().quotes.first()
                    && let Some(auth) = &quote.authorization_address
                    && auth.is_zero()
                {
                    return Err(AuthError::UnknownAccountQuote.into());
                }

                let key_metadata = quotes
                    .ty()
                    .quotes
                    .last()
                    .map(|quote| (*quote.intent.eoa(), quotes.ty().key_metadata.clone()));

                let id = self.send_intents(*quotes, capabilities, signature).await.inspect_err(
                    |err| {
                        error!(
                            %err,
                            "Failed to submit call bundle transaction.",
                        );
                    },
                )?;

                // why: the bundle is already submitted, so a failed write only costs the client
                // its sign-in hint for these keys.
                if let Some((eoa, entries)) = key_metadata
                    && !entries.is_empty()
                    && let Err(err) = self.inner.storage.write_key_metadata(eoa, &entries).await
                {
                    error!(%eoa, %err, "Failed to store key metadata");
                }

                id
            }
            PrepareCallsContext::PreCall(PreCallContext { mut call, chain_id }) => {
                let eoa = call.eoa;
                if eoa.is_zero() {
                    return Err(IntentError::MissingSender.into());
                }

                let provider = self.provider(chain_id)?;

                // Ensure that the key exists in the account
                match intent_key {
                    IntentKey::EoaRootKey => {
                        // If the key is the root EOA key, it always has control over the account
                    }
                    IntentKey::StoredKey(_) => {
                        let Some(key) = self
                            .get_keys_for_chain(call.eoa, chain_id)
                            .await?
                            .into_iter()
                            .find(|key| key.authorize_key.key.key_hash() == key_hash)
                        else {
                            return Err(KeysError::UnknownKeyHash(key_hash))?;
                        };

                        // We only support storing precalls signed by admin keys
                        if !key.authorize_key.key.isSuperAdmin {
                            return Err(KeysError::OnlyAdminKeyAllowed)?;
                        }
                    }
                }

                // Build the account
                let mut account = Account::new(eoa, &provider);
                if !account.is_delegated().await? {
                    let Some(stored) = self.inner.storage.read_account(&eoa).await? else {
                        return Err(StorageError::AccountDoesNotExist(eoa).into());
                    };

                    account = account.with_overrides(stored.state_overrides()?);
                }

                // Verify that signature is valid
                let orchestrator = account.get_orchestrator().await.map_err(RelayError::from)?;
                let (digest, _) = call.compute_eip712_data(
                    self.contracts().get_versioned_orchestrator(orchestrator)?,
                    chain_id,
                )?;

                if account.validate_signature(digest, signature.clone()).await? != Some(key_hash) {
                    return Err(KeysError::InvalidSignature.into());
                }

                // Store the precall
                call.signature = signature;
                self.inner.storage.store_precall(chain_id, call).await?;

                Default::default()
            }
        };

        Ok(SendPreparedCallsResponse { id })
    }

    async fn upgrade_account(&self, request: UpgradeAccountParameters) -> RpcResult<()> {
        let UpgradeAccountParameters { context, signatures } = request;
        tracing::Span::current().record("eth.chain_id", context.chain_id);

        let provider = self.provider(context.chain_id)?;

        // Ensures signature matches the requested account (7702 auth)
        let got = signatures
            .auth
            .recover_address_from_prehash(&context.authorization.signature_hash())
            .ok();
        if got != Some(context.address) {
            return Err(AuthError::InvalidAuthAddress { expected: context.address, got }.into());
        }

        let auth_address = *context.authorization.address();
        let delegated_account =
            Account::new(context.address, &provider).with_delegation_override(&auth_address);

        let mut storage_account = CreatableAccount::new(
            context.address,
            context.pre_call,
            context.authorization.into_signed(signatures.auth),
        );

        // Signed by the root eoa key.
        storage_account.pre_call =
            storage_account.pre_call.with_signature(signatures.exec.as_bytes().into());

        // Check the delegation implementation
        let impl_addr = delegated_account
            .delegation_implementation()
            .await?
            .ok_or(AuthError::InvalidDelegation(auth_address))?;

        if impl_addr != self.contracts().delegation_implementation() {
            return Err(AuthError::InvalidDelegation(impl_addr).into());
        }

        // Calculate precall digest.
        let (pre_call_digest, _) = storage_account
            .pre_call
            .compute_eip712_data(&self.contracts().orchestrator, context.chain_id)?;
        let (_, expected_nonce) = try_join!(
            // Ensures the initialization precall is successful.
            self.simulate_init(&storage_account, context.chain_id),
            // Get account nonce.
            async {
                provider
                    .get_transaction_count(context.address)
                    .pending()
                    .await
                    .map_err(RelayError::from)
            },
        )?;

        // Ensures signature matches the requested account (precall)
        let got = signatures.exec.recover_address_from_prehash(&pre_call_digest).ok();
        if got != Some(context.address) {
            return Err(
                IntentError::InvalidPreCallRecovery { expected: context.address, got }.into()
            );
        }

        // Ensures authorization nonce matches the requested account
        if expected_nonce != storage_account.signed_authorization.nonce {
            return Err(AuthError::AuthItemInvalidNonce {
                expected: expected_nonce,
                got: storage_account.signed_authorization.nonce,
            }
            .into());
        }

        // why: the context is not signed, so only metadata for keys the signed pre-call
        // authorizes is kept.
        let authorized = storage_account
            .authorized_keys()?
            .into_iter()
            .map(|key| key.hash)
            .collect::<HashSet<_>>();
        let key_metadata = context
            .key_metadata
            .into_iter()
            .filter(|entry| authorized.contains(&entry.key_hash))
            .map(|entry| entry.metadata.validate().map(|()| entry))
            .collect::<Result<Vec<_>, _>>()
            .map_err(RelayError::from)?;

        // Write to storage to be used on prepareCalls
        self.inner.storage.write_account(storage_account).await?;
        if !key_metadata.is_empty()
            && let Err(err) =
                self.inner.storage.write_key_metadata(context.address, &key_metadata).await
        {
            error!(address = %context.address, %err, "Failed to store key metadata");
        }

        Ok(())
    }

    async fn get_authorization(
        &self,
        parameters: GetAuthorizationParameters,
    ) -> RpcResult<GetAuthorizationResponse> {
        let GetAuthorizationParameters { address } = parameters;

        let account = self
            .inner
            .storage
            .read_account(&address)
            .await
            .map_err(|e| RelayError::InternalError(e.into()))?
            .ok_or_else(|| StorageError::AccountDoesNotExist(address))?;

        let authorization = account.signed_authorization.clone();

        let data = OrchestratorContract::executePreCallsCall {
            parentEOA: address,
            preCalls: vec![account.pre_call.clone()],
        }
        .abi_encode()
        .into();

        let to = self.contracts().orchestrator();

        Ok(GetAuthorizationResponse { authorization, data, to })
    }

    async fn get_calls_status(&self, id: BundleId) -> RpcResult<CallsStatus> {
        let tx_ids = self.inner.storage.get_bundle_transactions(id).await?;
        if tx_ids.is_empty() {
            return Err(StorageError::BundleDoesNotExist(id).into());
        }

        let tx_statuses =
            try_join_all(tx_ids.into_iter().map(|tx_id| async move {
                self.inner.storage.read_transaction_status(tx_id).await
            }))
            .await?;

        let any_pending = tx_statuses
            .iter()
            .any(|status| status.as_ref().is_none_or(|(_, status)| status.is_pending()));
        let any_failed = tx_statuses.iter().flatten().any(|(_, status)| status.is_failed());

        let receipts = tx_statuses
            .iter()
            .flatten()
            .filter_map(|(chain_id, status)| match status {
                TransactionStatus::Confirmed(receipt) => Some((*chain_id, receipt.clone())),
                _ => None,
            })
            .collect::<Vec<_>>();
        let block_numbers: HashMap<ChainId, BlockNumber> = HashMap::from_iter(
            try_join_all(receipts.iter().map(|(chain_id, _)| chain_id).unique().map(
                |chain_id| async move {
                    let provider = self.provider(*chain_id)?;
                    Ok::<_, RelayError>((*chain_id, provider.get_block_number().await?))
                },
            ))
            .await?
            .into_iter(),
        );
        let any_preconfs = receipts.iter().any(|(chain_id, receipt)| {
            receipt
                .block_number
                // SAFETY: we construct the hashmap using `receipts`, so there should never be a
                // block number missing here
                .is_some_and(|receipt_block| receipt_block > *block_numbers.get(chain_id).unwrap())
        });

        // note(onbjerg): this currently rests on the assumption that there is only one intent per
        // transaction, and that each transaction in a bundle originates from a single user
        //
        // in the future, this may not be the case, and we need to store the originating users
        // address in the txs table.
        //
        // note that we also assume that failure to decode a log as `IntentExecuted` means the
        // intent failed
        let any_reverted = receipts.iter().any(|(_, receipt)| {
            IntentExecuted::try_from_receipt(receipt).is_none_or(|e| e.has_error())
        });
        let all_reverted = receipts.iter().all(|(_, receipt)| {
            IntentExecuted::try_from_receipt(receipt).is_none_or(|e| e.has_error())
        });

        let status = if any_failed {
            CallStatusCode::Failed
        } else if any_pending {
            CallStatusCode::Pending
        } else if all_reverted {
            CallStatusCode::Reverted
        } else if any_reverted {
            CallStatusCode::PartiallyReverted
        } else if any_preconfs {
            CallStatusCode::PreConfirmed
        } else {
            CallStatusCode::Confirmed
        };

        let capabilities = if tx_statuses.len() > 1 {
            self.inner
                .storage
                .get_interop_status(id)
                .await?
                .map(|status| CallsStatusCapabilities { interop_status: Some(status) })
        } else {
            None
        };

        Ok(CallsStatus {
            id,
            status,
            receipts: receipts
                .into_iter()
                .map(|(chain_id, receipt)| CallReceipt {
                    chain_id,
                    logs: receipt.inner.logs().to_vec(),
                    status: receipt.status().into(),
                    block_hash: receipt.block_hash,
                    block_number: receipt.block_number,
                    gas_used: receipt.gas_used,
                    transaction_hash: receipt.transaction_hash,
                })
                .collect(),
            capabilities,
        })
    }

    #[instrument(skip(self), fields(address = %params.address))]
    async fn get_calls_history(
        &self,
        params: GetCallsHistoryParameters,
    ) -> RpcResult<GetCallsHistoryResponse> {
        if params.limit == 0 || params.limit > 100 {
            return Err(RelayError::internal_msg("limit must be between 1 and 100").into());
        }

        // The index counts from the first entry in the requested order, so with no index a read
        // starts at the oldest bundle for asc and at the newest for desc.
        let offset = params.index.unwrap_or(0);
        let sort_desc = matches!(params.sort, SortDirection::Desc);

        // Fetch bundles from underlying storage
        let bundles = self
            .inner
            .storage
            .get_bundles_by_address(params.address, params.limit, offset, sort_desc)
            .await?;

        let entries_futures = bundles.into_iter().enumerate().map(async |(idx, history_entry)| {
            let index: u64 = offset + idx as u64;

            // Helper to remove fee from asset diffs to avoid confusing the user
            let remove_fee = |diffs: Option<&mut AssetDiffs>, intent: &Intent| {
                if let Some(diffs) = diffs {
                    diffs.remove_payer_fee(
                        if intent.payer().is_zero() { *intent.eoa() } else { intent.payer() },
                        intent.payment_token().into(),
                        intent.total_payment_amount(),
                    );
                }
            };

            let entry = match history_entry {
                // Multi-chain bundle path
                BundleHistoryEntry::Interop { bundle: bundle_with_status, timestamp } => {
                    let bundle = &bundle_with_status.bundle;
                    let status = bundle_with_status.status;

                    // Extract key hash from first destination transaction signature
                    // For 65-byte EOA signatures, use 0x0 as keyHash
                    let key_hash = bundle
                        .dst_txs
                        .first()
                        .and_then(|tx| match &tx.kind {
                            RelayTransactionKind::Intent { quote, .. } => {
                                if quote.intent.signature().len() == 65 {
                                    // Signed by the root eoa key.
                                    Some(B256::ZERO)
                                } else {
                                    Signature::decode_key_hash(quote.intent.signature())
                                }
                            }
                            _ => None,
                        })
                        .unwrap_or(B256::ZERO);

                    // Get transaction statuses using batch method
                    let all_tx_ids: Vec<_> = bundle
                        .src_txs
                        .iter()
                        .chain(bundle.dst_txs.iter())
                        .map(|tx| tx.id)
                        .collect();

                    let tx_statuses =
                        self.inner.storage.read_transaction_statuses(&all_tx_ids).await?;

                    let mut transactions = Vec::with_capacity(tx_statuses.len());
                    for tx_status_opt in &tx_statuses {
                        if let Some((chain_id, tx_status)) = tx_status_opt
                            && let Some(tx_hash) = tx_status.tx_hash()
                        {
                            transactions.push(CallHistoryTransaction {
                                chain_id: *chain_id,
                                transaction_hash: tx_hash,
                            });
                        }
                    }

                    // Extract quotes from bundle (both src and dst transactions)
                    let quotes = bundle
                        .src_txs
                        .iter()
                        .chain(bundle.dst_txs.iter())
                        .filter_map(|tx| match &tx.kind {
                            RelayTransactionKind::Intent { quote, .. } => Some((**quote).clone()),
                            _ => None,
                        })
                        .collect::<Vec<_>>();

                    // Retrieve stored asset diffs for this bundle and collect block numbers to find
                    // asset prices.
                    let mut asset_diff = AssetDiffResponse::default();
                    let mut chain_block_numbers = HashMap::default();

                    for (diffs_opt, status_opt) in self
                        .inner
                        .storage
                        .read_asset_diffs(all_tx_ids)
                        .await?
                        .into_iter()
                        .zip(&tx_statuses)
                    {
                        if let Some(diffs) = diffs_opt
                            && let Some((chain_id, status)) = status_opt
                        {
                            asset_diff.asset_diffs.entry(*chain_id).or_insert(diffs);
                            if let TransactionStatus::Confirmed(receipt) = status
                                && let Some(block_number) = receipt.block_number
                            {
                                chain_block_numbers.insert(*chain_id, block_number);
                            }
                        }
                    }

                    let intents = join_all(
                        bundle.src_txs.iter().chain(bundle.dst_txs.iter()).enumerate().map(
                            |(idx, tx)| {
                                self.resolve_intent(
                                    tx.kind.chain_id(),
                                    tx_statuses.get(idx).and_then(|s| s.as_ref()).map(|(_, s)| s),
                                    tx.kind.quote_ref(),
                                )
                            },
                        ),
                    )
                    .await;

                    // Remove fees for all decoded intents
                    for (chain_id, intent) in intents.into_iter().flatten() {
                        remove_fee(asset_diff.asset_diffs.get_mut(&chain_id), &intent);
                    }

                    asset_diff
                        .populate_historical_prices(
                            &self.inner.storage,
                            &self.inner.chains,
                            self.block_timestamps(chain_block_numbers).await,
                            &quotes,
                        )
                        .await?;

                    CallHistoryEntry {
                        id: bundle.id,
                        index,
                        status: status.to_call_status_code(),
                        timestamp,
                        transactions,
                        key_hash,
                        capabilities: CallHistoryCapabilities { asset_diff, quotes },
                    }
                }

                // Single-chain bundle path
                BundleHistoryEntry::SingleChain {
                    bundle_id,
                    chain_id,
                    quote,
                    tx_hash,
                    timestamp,
                } => {
                    let (key_hash, quotes) = if let Some(ref quote) = quote {
                        let key_hash = if quote.intent.signature().len() == 65 {
                            // Signed by root eoa key
                            B256::ZERO
                        } else {
                            Signature::decode_key_hash(quote.intent.signature())
                                .unwrap_or(B256::ZERO)
                        };
                        (key_hash, vec![*quote.clone()])
                    } else {
                        // Old transaction without stored quote data
                        (B256::ZERO, vec![])
                    };

                    // Build transaction list (only if tx_hash exists)
                    let transactions = tx_hash
                        .map(|tx_hash| {
                            vec![CallHistoryTransaction { chain_id, transaction_hash: tx_hash }]
                        })
                        .unwrap_or_default();

                    // Get tx_id from bundle_transactions table
                    let tx_ids = self.inner.storage.get_bundle_transactions(bundle_id).await?;

                    // Retrieve stored asset diffs for this bundle
                    let stored_diffs = self.inner.storage.read_asset_diffs(tx_ids.clone()).await?;
                    let mut asset_diff = AssetDiffResponse::default();
                    for diffs in stored_diffs.into_iter().flatten() {
                        asset_diff.asset_diffs.entry(chain_id).or_insert(diffs);
                    }

                    let tx_status_opt = if let Some(&tx_id) = tx_ids.first() {
                        self.inner.storage.read_transaction_status(tx_id).await?
                    } else {
                        None
                    };

                    if let Some((chain_id, intent)) = self
                        .resolve_intent(
                            chain_id,
                            tx_status_opt.as_ref().map(|(_, s)| s),
                            quote.as_deref(),
                        )
                        .await
                    {
                        remove_fee(asset_diff.asset_diffs.get_mut(&chain_id), &intent);
                    }

                    if let Some((_, status)) = &tx_status_opt
                        && let TransactionStatus::Confirmed(receipt) = status
                        && let Some(block_number) = receipt.block_number
                    {
                        asset_diff
                            .populate_historical_prices(
                                &self.inner.storage,
                                &self.inner.chains,
                                self.block_timestamps(HashMap::from_iter([(
                                    chain_id,
                                    block_number,
                                )]))
                                .await,
                                &quotes,
                            )
                            .await?;
                    }

                    let call_status = tx_status_opt
                        .map(|(_, tx_status)| tx_status.to_call_status_code())
                        .unwrap_or(CallStatusCode::Pending);

                    CallHistoryEntry {
                        id: bundle_id,
                        index,
                        status: call_status,
                        timestamp,
                        transactions,
                        key_hash,
                        capabilities: CallHistoryCapabilities { asset_diff, quotes },
                    }
                }
            };

            Ok::<_, StorageError>(entry)
        });

        Ok(try_join_all(entries_futures).await?)
    }

    async fn verify_signature(
        &self,
        parameters: VerifySignatureParameters,
    ) -> RpcResult<VerifySignatureResponse> {
        let VerifySignatureParameters { address, digest, signature, chain_id } = parameters;
        tracing::Span::current().record("eth.chain_id", chain_id);

        let mut init_pre_call = None;
        let mut account = Account::new(address, self.provider(chain_id)?);
        // Get keys for the specific chain (treat errors as no keys available)
        let keys = self.get_keys_for_chain(address, chain_id).await?;
        let signatures: Vec<Bytes> = keys
            .iter()
            .filter_map(|k| {
                k.authorize_key.key.isSuperAdmin.then_some(
                    Signature {
                        innerSignature: signature.clone(),
                        keyHash: k.authorize_key.key.key_hash(),
                        prehash: false,
                    }
                    .abi_encode_packed()
                    .into(),
                )
            })
            .collect();

        if !account.is_delegated().await? {
            let Some(stored) = self.inner.storage.read_account(&address).await? else {
                return Err(StorageError::AccountDoesNotExist(address).into());
            };

            account = account.with_overrides(stored.state_overrides()?);

            init_pre_call = Some(stored.pre_call);
        }

        let digest = account.digest_erc1271(digest);

        let results = try_join_all(
            signatures.into_iter().map(|signature| account.validate_signature(digest, signature)),
        )
        .await?;

        let key_hash = results.into_iter().find_map(|result| result);

        let proof = key_hash.map(|key_hash| ValidSignatureProof {
            account: account.address(),
            key_hash,
            init_pre_call,
        });

        return Ok(VerifySignatureResponse { valid: proof.is_some(), proof });
    }

    async fn add_faucet_funds(
        &self,
        parameters: AddFaucetFundsParameters,
    ) -> RpcResult<AddFaucetFundsResponse> {
        let AddFaucetFundsParameters { token_address, address, chain_id, value } = parameters;
        tracing::Span::current().record("eth.chain_id", chain_id);

        info!(
            "Processing faucet request for {} on chain {} with amount {}",
            address, chain_id, value
        );

        let chain =
            self.inner.chains.get(chain_id).ok_or(RelayError::UnsupportedChain(chain_id))?;

        // Disallow faucet usage on mainnet chains
        if alloy_chains::Chain::from(chain_id).named().is_some_and(|c| !c.is_testnet()) {
            warn!("Faucet request blocked on mainnet (chain {chain_id})");
            return Ok(AddFaucetFundsResponse {
                transaction_hash: None,
                message: Some("Faucet disabled on mainnet".to_string()),
            });
        }

        // Token must be a configured fee token on this chain
        let fee_tokens = chain.assets().fee_tokens();
        if !fee_tokens.iter().any(|(_, d)| d.address == token_address) {
            error!("Token address {} not supported for chain {}", token_address, chain_id);
            return Ok(AddFaucetFundsResponse {
                transaction_hash: None,
                message: Some("Token address not supported".to_string()),
            });
        }

        // Build calldata for mint(recipient, value)
        let calldata: Bytes = IERC20::mintCall { recipient: address, value }.abi_encode().into();

        // Estimate gas; if it fails, treat as not supported (e.g., token lacks mint or requires
        // role)
        let gas_limit = match chain
            .provider()
            .estimate_gas(
                TransactionRequest::default().to(token_address).input(calldata.clone().into()),
            )
            .await
        {
            Ok(g) => g,
            Err(e) => {
                error!(
                    "Faucet mint not supported for token {token_address} on chain {chain_id}: {e}"
                );
                return Ok(AddFaucetFundsResponse {
                    transaction_hash: None,
                    message: Some("Token address not supported".to_string()),
                });
            }
        };

        // Build internal transaction; TransactionService will pick an active relay signer
        let relay_tx = RelayTransaction::new_internal(
            TxKind::Call(token_address),
            calldata,
            chain.id(),
            gas_limit,
        );

        // Send and wait for confirmation
        let handle = chain.transactions().clone();
        let _ = handle.send_transaction(relay_tx.clone()).await.map_err(RelayError::from)?;
        let status = handle.wait_for_tx(relay_tx.id).await.map_err(|_| {
            RelayError::InternalError(eyre::eyre!("failed to wait for transaction"))
        })?;

        if !status.is_confirmed() {
            error!("Faucet funding failed");
            return Ok(AddFaucetFundsResponse {
                transaction_hash: status.tx_hash(),
                message: Some("Faucet funding failed".to_string()),
            });
        }

        Ok(AddFaucetFundsResponse {
            transaction_hash: status.tx_hash(),
            message: Some("Faucet funding successful".to_string()),
        })
    }

    async fn eth_call(&self, ext: &Extensions, parameters: EthCallParameters) -> RpcResult<Bytes> {
        let EthCallParameters { chain_id, to, data } = parameters;
        tracing::Span::current().record("eth.chain_id", chain_id);

        // Authenticated first, and before the allowlist is consulted: an
        // anonymous caller should not be able to use the error message to map
        // which contracts we read.
        if ext.get::<VerifiedSub>().is_none() {
            return Err(RelayError::ReadRequiresAuth.into());
        }

        if !is_read_allowed(chain_id, to) {
            warn!("wallet_ethCall refused for {to} on chain {chain_id}");
            return Err(RelayError::ReadNotAllowed { chain: chain_id, to }.into());
        }

        let provider = self.provider(chain_id)?;

        // `to` and `input` only. No `from`, no value, no gas, no block tag —
        // see EthCallParameters for why the caller cannot reach any of them.
        let result = provider
            .call(TransactionRequest::default().to(to).input(data.into()))
            .await
            .map_err(RelayError::from)?;

        Ok(result)
    }

    async fn execute_pre_calls(
        &self,
        ext: &Extensions,
        parameters: ExecutePreCallsParameters,
    ) -> RpcResult<ExecutePreCallsResponse> {
        let ExecutePreCallsParameters { address: eoa, chain_id } = parameters;
        tracing::Span::current().record("eth.chain_id", chain_id);
        let quota_user = self.inner.sponsorship.quota_user(
            ext.get::<VerifiedSub>().map(|sub| sub.0.as_str()),
            ext.get::<VerifiedAgent>().map(|agent| agent.0.as_str()),
            chain_id,
        );
        let user_id = quota_user.as_deref();
        if ext.get::<TokenWallets>().is_some_and(|wallets| !wallets.permits(eoa)) {
            return Err(RelayError::AddressNotInToken { eoa }.into());
        }

        let chain =
            self.inner.chains.get(chain_id).ok_or(RelayError::UnsupportedChain(chain_id))?;
        let provider = self.provider(chain_id)?;

        let stored = self.inner.storage.read_precalls_for_eoa(chain_id, eoa).await?;
        if stored.is_empty() {
            return Err(RelayError::NoStoredPreCalls { eoa, chain: chain_id }.into());
        }

        // Not delegated here yet: the transaction carries the account's 7702
        // authorization, and the init precall runs first, the order a first
        // intent uses in `prepare_calls`.
        let mut account = Account::new(eoa, &provider);
        let (mut pre_calls, authorization_list) =
            match self.delegation_status(&eoa, chain_id).await? {
                DelegationStatus::Delegated { .. } => (Vec::new(), Vec::new()),
                DelegationStatus::Stored { account: creatable, .. } => {
                    account = account.with_overrides(creatable.state_overrides()?);
                    (vec![creatable.pre_call.clone()], vec![creatable.signed_authorization.clone()])
                }
                DelegationStatus::None { .. } => {
                    return Err(RelayError::Auth(AuthError::EoaNotDelegated(eoa).boxed()).into());
                }
            };

        // Per sequence, keep the precalls whose nonce continues the on-chain
        // count. A consumed nonce is stale and leaves storage; a gap means an
        // earlier signature is missing, so that sequence stops there.
        let mut executable = Vec::new();
        for (seq_key, calls) in stored
            .into_iter()
            .sorted_by_key(|call| call.nonce)
            .into_group_map_by(|call| call.nonce >> 64)
        {
            let mut nonce = account
                .get_nonce_for_sequence(U192::from(seq_key))
                .await
                .map_err(RelayError::from)?;
            for call in calls {
                if call.nonce == nonce {
                    executable.push(call);
                    nonce += U256::from(1);
                } else if call.nonce < nonce {
                    self.inner.storage.remove_precall(chain_id, eoa, call.nonce).await?;
                } else {
                    break;
                }
            }
        }
        if executable.is_empty() {
            return Err(RelayError::NoStoredPreCalls { eoa, chain: chain_id }.into());
        }

        let calls = executable
            .iter()
            .map(|call| call.calls())
            .collect::<Result<Vec<_>, _>>()
            .map_err(RelayError::from)?
            .concat();
        if !self.inner.sponsorship.is_sponsored(eoa, user_id, &calls, chain_id).await? {
            return Err(RelayError::PreCallsNotSponsored { eoa, chain: chain_id }.into());
        }

        let nonces = executable.iter().map(|call| call.nonce).collect::<Vec<_>>();
        pre_calls.extend(executable);

        // The orchestrator the account points at is the one `send_prepared_calls`
        // computed the stored digests against.
        let orchestrator = account.get_orchestrator().await.map_err(RelayError::from)?;
        let calldata: Bytes =
            OrchestratorContract::executePreCallsCall { parentEOA: eoa, preCalls: pre_calls }
                .abi_encode()
                .into();

        let mut request =
            TransactionRequest::default().to(orchestrator).input(calldata.clone().into());
        if !authorization_list.is_empty() {
            request.authorization_list = Some(authorization_list.clone());
        }
        let gas_limit = provider.estimate_gas(request).await.map_err(RelayError::from)?;

        let quota_subject = self.inner.sponsorship.resolve_quota_subject(eoa, user_id, chain_id);
        let tx = RelayTransaction::new_internal(
            TxKind::Call(orchestrator),
            calldata,
            chain_id,
            gas_limit,
        )
        .with_authorization_list(authorization_list)
        .with_quota_subject(quota_subject.clone())
        .with_sponsored_for(eoa);

        // Nothing is prepared ahead here, so the hold starts out sent.
        let (tx, hold) = if let Some(subject) = &quota_subject {
            let fees = provider.estimate_eip1559_fees().await.map_err(RelayError::from)?;
            let digest = *tx.id;
            // why: this lands now and is one transaction, so nothing stacks on its maximum.
            let costs = [SponsoredCost {
                chain_id,
                gas_limit,
                max_fee_per_gas: fees.max_fee_per_gas,
                expected: U256::MAX,
            }];
            let until = Utc::now() + SENT_SPONSORSHIP_HOLD;
            let costs = costs.map(|cost| (subject.clone(), cost));
            if !self.inner.sponsorship.hold(digest, costs, true, until).await? {
                return Err(RelayError::PreCallsNotSponsored { eoa, chain: chain_id }.into());
            }
            // why: the signer would otherwise pay any price, and past this one the hold is no
            // longer the most it can cost.
            (
                tx.with_max_fee_per_gas(fees.max_fee_per_gas).with_sponsorship_hold(Some(digest)),
                Some(digest),
            )
        } else {
            (tx, None)
        };

        let handle = chain.transactions().clone();
        if let Err(err) = handle.send_transaction(tx.clone()).await {
            if let Some(digest) = hold {
                self.inner.storage.release_sponsorship(digest, chain_id).await?;
            }
            return Err(RelayError::from(err).into());
        }
        let status = handle.wait_for_tx(tx.id).await.map_err(|_| {
            RelayError::InternalError(eyre::eyre!("failed to wait for transaction"))
        })?;
        let receipt = match status {
            TransactionStatus::Confirmed(receipt) if receipt.status() => receipt,
            TransactionStatus::Confirmed(receipt) => {
                return Err(RelayError::InternalError(eyre::eyre!(
                    "precall execution {} reverted on chain {chain_id}",
                    receipt.transaction_hash
                ))
                .into());
            }
            other => {
                return Err(RelayError::InternalError(eyre::eyre!(
                    "precall execution for {eoa} on chain {chain_id} did not confirm ({:?})",
                    other.tx_hash()
                ))
                .into());
            }
        };

        for nonce in &nonces {
            self.inner.storage.remove_precall(chain_id, eoa, *nonce).await?;
        }

        Ok(ExecutePreCallsResponse { transaction_hash: receipt.transaction_hash, nonces })
    }

    async fn sponsorship_quota(
        &self,
        ext: &Extensions,
        parameters: SponsorshipQuotaParameters,
    ) -> RpcResult<SponsorshipQuotaResponse> {
        let SponsorshipQuotaParameters { chain_id, account } = parameters;
        tracing::Span::current().record("eth.chain_id", chain_id);

        // The ledger is keyed by identity; an anonymous caller has none, and
        // must not be able to read another account's spend.
        let Some(sub) = ext.get::<VerifiedSub>() else {
            return Err(RelayError::ReadRequiresAuth.into());
        };

        let agent = ext.get::<VerifiedAgent>().map(|agent| agent.0.as_str());
        let user_id = self.inner.sponsorship.quota_user(Some(sub.0.as_str()), agent, chain_id);
        self.inner
            .sponsorship
            .quota_status(account, user_id.as_deref(), chain_id)
            .await
            .map_err(RelayError::from)?
            .ok_or_else(|| RelayError::QuotaNeedsAccount.into())
    }
}

/// Who a request came from, as far as the auth layer could tell.
#[derive(Debug, Clone, Copy)]
struct Caller<'a> {
    /// The verified user id.
    user_id: Option<&'a str>,
    /// The agent client the verified token names, for a quota of its own where a chain's
    /// policy gives it one.
    agent: Option<&'a str>,
    /// The addresses the caller's token lists, when that is being enforced.
    wallets: Option<&'a TokenWallets>,
}

/// Implementation of the Ithaca `relay_` namespace.
#[derive(Debug)]
pub(super) struct RelayInner {
    /// The contract addresses.
    contracts: VersionedContracts,
    /// The chains supported by the relay.
    chains: Arc<Chains>,
    /// The fee recipient address.
    fee_recipient: Address,
    /// The signer used to sign quotes.
    quote_signer: DynSigner,
    /// The signer used to sign fund transfers.
    funder_signer: DynSigner,
    /// Quote related configuration.
    quote_config: QuoteConfig,
    /// Price oracle.
    price_oracle: PriceOracle,
    /// Storage
    storage: RelayStorage,
    /// AssetInfo
    asset_info: AssetInfoServiceHandle,
    /// Escrow refund threshold in seconds
    escrow_refund_threshold: u64,
    /// Gas-sponsorship policy evaluator.
    sponsorship: SponsorshipEvaluator,
    /// Which addresses a client may name as fee payer.
    fee_payers: FeePayerConfig,
    /// Intents decoded from confirmed transactions, keyed by chain and transaction hash.
    ///
    /// `wallet_getCallsHistory` is polled, and without this every poll refetches every
    /// confirmed transaction on the page. A transaction hash pins its input, so entries
    /// never go stale.
    // ponytail: whole intents are cached, a few MB at capacity; cache only the payer, token
    // and amount that `remove_fee` reads if memory ever matters.
    confirmed_intents: Mutex<LruMap<(ChainId, B256), Intent>>,
    /// Block timestamps used to look up historical prices, keyed by chain and block number.
    block_timestamps: Mutex<LruMap<(ChainId, BlockNumber), u64>>,
}

/// Returns the value cached under `key`, or awaits `fetch` and caches it when it is `Some`.
///
/// The lock is only held to read or write the map, never across `fetch`.
async fn read_through<K, V>(
    cache: &Mutex<LruMap<K, V>>,
    key: K,
    fetch: impl Future<Output = Option<V>>,
) -> Option<V>
where
    K: Hash + PartialEq,
    V: Clone,
{
    let cached = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&key).cloned();
    if cached.is_some() {
        return cached;
    }
    let value = fetch.await?;
    cache.lock().unwrap_or_else(|e| e.into_inner()).insert(key, value.clone());
    Some(value)
}

impl Relay {
    /// Returns all the shared contracts.
    pub fn contracts(&self) -> &VersionedContracts {
        &self.inner.contracts
    }

    /// Creates an escrow struct for funding intents.
    fn create_escrow_structs(
        &self,
        context: &FundingIntentContext,
    ) -> Result<Vec<Escrow>, RelayError> {
        self.inner.chains.interop().ok_or(QuoteError::MultichainDisabled)?;
        let salt = B192::random().as_slice()[..ESCROW_SALT_LENGTH].try_into().map_err(|_| {
            RelayError::InternalError(eyre::eyre!("Failed to create salt from B192"))
        })?;

        // Calculate refund timestamp
        let current_timestamp = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(RelayError::internal)?
            .as_secs();
        let refund_timestamp =
            U256::from(current_timestamp.saturating_add(self.inner.escrow_refund_threshold));

        context
            .assets
            .iter()
            .map(|(asset, amount)| {
                Ok(Escrow {
                    salt,
                    depositor: context.eoa,
                    recipient: self.inner.contracts.funder.address,
                    token: asset.address(),
                    settler: self.inner.chains.settler_address(context.chain_id)?,
                    sender: context.output_orchestrator,
                    settlementId: context.output_intent_digest,
                    senderChainId: U256::from(context.output_chain_id),
                    escrowAmount: *amount,
                    refundAmount: *amount,
                    refundTimestamp: refund_timestamp,
                })
            })
            .collect()
    }

    /// Builds the escrow calls based on the asset type.
    ///
    /// IMPORTANT: The escrow call is always placed last in the returned vector.
    /// This ordering is critical as it's relied upon by other parts of the system
    /// (e.g., extract_escrow_details) for efficient parsing.
    fn build_escrow_calls(&self, escrows: Vec<Escrow>) -> Vec<Call> {
        // ERC20 token: approve then escrow (escrow is last)
        let mut calls = escrows
            .iter()
            .filter(|escrow| !escrow.token.is_zero())
            .map(|escrow| Call {
                to: escrow.token,
                value: U256::ZERO,
                data: IERC20::approveCall {
                    spender: self.inner.contracts.escrow.address,
                    amount: escrow.escrowAmount,
                }
                .abi_encode()
                .into(),
            })
            .collect::<Vec<_>>();

        calls.push(Call {
            to: self.inner.contracts.escrow.address,
            // Native token: include value
            value: escrows
                .iter()
                .filter(|escrow| escrow.token.is_zero())
                .map(|escrow| escrow.escrowAmount)
                .sum(),
            data: IEscrow::escrowCall { _escrows: escrows }.abi_encode().into(),
        });

        calls
    }

    /// Builds a funding intent for multichain operations.
    ///
    /// Creates the necessary calls to escrow funds on an input chain that will
    /// be used to fund a multichain intent execution on the output chain.
    ///
    /// Note: The escrow call is always placed last in the call sequence. This is
    /// relied upon by the extract_escrow_details method for efficient parsing.
    fn build_funding_intent(
        &self,
        context: FundingIntentContext,
        intent_key: IntentKey<CallKey>,
    ) -> Result<PrepareCallsParameters, RelayError> {
        let escrows = self.create_escrow_structs(&context)?;
        let calls = self.build_escrow_calls(escrows);

        Ok(PrepareCallsParameters {
            calls,
            chain_id: context.chain_id,
            from: Some(context.eoa),
            capabilities: PrepareCallsCapabilities {
                authorize_keys: vec![],
                meta: Meta { fee_payer: None, fee_token: Some(context.fee_token), nonce: None },
                revoke_keys: vec![],
                pre_calls: vec![],
                pre_call: false,
                required_funds: vec![],
            },
            state_overrides: Default::default(),
            balance_overrides: Default::default(),
            key: intent_key.into_stored_key(),
        })
    }

    /// Determines if a digest should be wrapped for ERC1271 validation.
    ///
    /// Wrapping is needed when:
    /// - It's using a KeyType::Secp256k1
    /// - The key's address derived from the public key is delegated on-chain, OR
    /// - The key has stored authorization AND the key's address matches the EOA (signing for
    ///   itself)
    /// - AND the implementation version is >= 0.5.0
    ///
    /// Returns the key address if wrapping is needed, None otherwise.
    async fn should_erc1271_wrap<P: Provider>(
        &self,
        request: &PrepareCallsParameters,
        from_delegation_status: &Option<DelegationStatus>,
        provider: &P,
    ) -> Result<Option<Address>, RelayError> {
        let Some(public_key) = request.key.as_ref().and_then(|k| k.as_secp256k1()) else {
            return Ok(None);
        };

        let key_address = Address::from_slice(&public_key[12..]);

        // If the key address matches the EOA address AND we have a delegation status, use it
        // Otherwise, fetch the delegation status for the key address
        let status = if request.from == Some(key_address) && from_delegation_status.is_some() {
            from_delegation_status.clone()
        } else {
            Account::new(key_address, provider).delegation_status(&self.inner.storage).await.ok()
        };

        // Only wrap if it's an IthacaAccount >=0.5
        let needs_wrapping = status.as_ref().is_some_and(|s| {
            if (s.is_delegated() || (s.is_stored() && request.from == Some(key_address)))
                && let Ok(impl_addr) = s.try_implementation()
            {
                return self.is_ithaca_account(impl_addr, semver::Version::new(0, 5, 0));
            }
            false
        });

        Ok(needs_wrapping.then_some(key_address))
    }

    /// Resolves the intent for a transaction: fetches from chain if confirmed, otherwise returns
    /// the one from quote if present.
    ///
    /// Intents published on chain may have a different paymentAmount than the stored quote (less)
    /// because of chain fees.
    async fn resolve_intent(
        &self,
        chain_id: ChainId,
        status: Option<&TransactionStatus>,
        quote: Option<&Quote>,
    ) -> Option<(ChainId, Intent)> {
        if let Some(status) = status
            && let Some(tx_hash) = status.tx_hash()
            && status.is_confirmed()
            && let Some(decoded_intent) =
                read_through(&self.inner.confirmed_intents, (chain_id, tx_hash), async {
                    let provider = self.provider(chain_id).ok()?;
                    let tx = provider.get_transaction_by_hash(tx_hash).await.ok()??;
                    Intent::decode_execute(tx.inner.input()).ok()
                })
                .await
        {
            return Some((chain_id, decoded_intent));
        }

        if let Some(quote) = quote {
            // InFlight/Pending/Failed, use quote intent
            return Some((chain_id, quote.intent.clone()));
        }

        // <= v26 were not storing quotes, for any pending/inflight/failed this will need to return
        // None
        None
    }

    /// Returns the timestamp of each `(chain, block)`, skipping blocks that could not be fetched.
    async fn block_timestamps(
        &self,
        blocks: HashMap<ChainId, BlockNumber>,
    ) -> alloy::primitives::map::HashMap<ChainId, u64> {
        join_all(blocks.into_iter().map(async |(chain_id, number)| {
            let timestamp = read_through(&self.inner.block_timestamps, (chain_id, number), async {
                let block = self.provider(chain_id).ok()?.get_block(number.into()).await.ok()??;
                Some(block.header.timestamp)
            })
            .await?;
            Some((chain_id, timestamp))
        }))
        .await
        .into_iter()
        .flatten()
        .collect()
    }
}

#[derive(Debug)]
struct IdentityParameters {
    /// Root EOA address.
    root_eoa: Address,
    /// Key
    key: IntentKey<CallKey>,
}

impl IdentityParameters {
    /// Creates a new [`IdentityParameters`] instance from the provided key.
    ///
    /// If the key is not provided, it will be derived from the root EOA address as
    /// [`KeyType::Secp256k1`] key.
    pub fn new(key: Option<&CallKey>, root_eoa: Address) -> Self {
        if let Some(key) = key {
            Self { root_eoa, key: IntentKey::StoredKey(key.clone()) }
        } else {
            Self { root_eoa, key: IntentKey::EoaRootKey }
        }
    }
}

/// Adjusts a balance based on the difference in decimals.
///
/// # Example
/// - USDC on chain A has 6 decimals, balance = 1_000_000 (represents 1 USDC)
/// - USDC on chain B has 18 decimals
/// - Result: 1_000_000_000_000_000_000 (represents 1 USDC with 18 decimals)
pub fn adjust_balance_for_decimals(balance: U256, from_decimals: u8, to_decimals: u8) -> U256 {
    let diff = (from_decimals as i32) - (to_decimals as i32);
    let factor = U256::from(10).pow(U256::from(diff.unsigned_abs()));

    if diff > 0 { balance / factor } else { balance * factor }
}

/// Whether `key` may run `upgradeProxyAccount`: the account lets only the EOA key or a super
/// admin make a self-call, so a session key, hooked or not, may not.
fn may_upgrade(key: &IntentKey<Key>) -> bool {
    key.as_stored_key().is_none_or(|key| key.isSuperAdmin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::U40;
    use alloy::primitives::U256;

    #[test]
    fn only_an_admin_key_may_upgrade() {
        assert!(may_upgrade(&IntentKey::EoaRootKey));
        assert!(may_upgrade(&IntentKey::StoredKey(Key::webauthn(Bytes::new(), U40::ZERO, true))));
        // A hooked key is a session key to the relay: its policy lives on chain only.
        assert!(!may_upgrade(&IntentKey::StoredKey(Key::p256(Bytes::new(), U40::ZERO, false))));
        assert!(!may_upgrade(&IntentKey::StoredKey(Key::secp256k1(
            Address::ZERO,
            U40::ZERO,
            false
        ))));
    }

    #[test]
    fn test_adjust_balance_for_decimals() {
        // Converting from 6 decimals to 18 decimals
        let balance_6_decimals = U256::from(1_000_000u64);
        let result = adjust_balance_for_decimals(balance_6_decimals, 6, 18);
        assert_eq!(result, U256::from(1_000_000_000_000_000_000u128));

        // Converting from 18 decimals to 6 decimals
        let balance_18_decimals = U256::from(1_000_000_000_000_000_000u128);
        let result = adjust_balance_for_decimals(balance_18_decimals, 18, 6);
        assert_eq!(result, U256::from(1_000_000u64));

        // Same decimals, no change
        let balance = U256::from(123_456_789u64);
        let result = adjust_balance_for_decimals(balance, 6, 6);
        assert_eq!(result, balance);
    }

    #[tokio::test]
    async fn read_through_caches_hits_but_not_misses() {
        let cache = Mutex::new(LruMap::new(ByLength::new(2)));

        // A miss is not cached, so the next read fetches again.
        assert_eq!(read_through(&cache, 1u64, async { None::<u64> }).await, None);
        assert_eq!(read_through(&cache, 1, async { Some(10) }).await, Some(10));

        // Cached from here on: the fetch is never polled.
        assert_eq!(read_through(&cache, 1, async { unreachable!() }).await, Some(10));
    }
}
