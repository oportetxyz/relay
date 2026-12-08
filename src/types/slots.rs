//! ERC20 balance storage slot discovery and caching.

use crate::{
    error::RelayError,
    types::{Assets, IERC20::balanceOfCall},
};
use alloy::{
    contract::StorageSlotFinder,
    primitives::{Address, B256, keccak256},
    providers::{Provider, ext::DebugApi},
    rpc::types::{
        BlockId, TransactionRequest,
        trace::geth::{GethDebugTracingCallOptions, GethDebugTracingOptions, GethTrace},
    },
    sol_types::SolCall,
    transports::TransportError,
};
use dashmap::DashMap;
use futures::future::join_all;
use std::sync::Arc;
use tracing::{debug, warn};

/// ERC20 balance storage slot tracker for a chain.
#[derive(Debug, Clone)]
pub struct Erc20Slots {
    /// Storage layout for each token address.
    layouts: Arc<DashMap<Address, BalanceLayout>>,
    /// Cache for unknown layout slots: (token, account) -> slot
    account_slots: Arc<DashMap<(Address, Address), B256>>,
}

impl Erc20Slots {
    /// Initialize the tracker by discovering mappings for all assets.
    pub async fn new<P: Provider + DebugApi>(
        provider: P,
        assets: &Assets,
    ) -> Result<Self, RelayError> {
        let instance =
            Self { layouts: Arc::new(DashMap::new()), account_slots: Arc::new(DashMap::new()) };

        // This will populate the cache with discovered layouts
        let test_account = Address::random();
        join_all(
            assets.iter().filter(|(_, desc)| desc.address != Address::ZERO).map(|(_, desc)| {
                instance.compute_balance_slot(&provider, desc.address, test_account)
            }),
        )
        .await;

        Ok(instance)
    }

    /// Get the storage slot for an ERC20 balance.
    ///
    /// 1. If layout cached:
    ///    - Standard or Solady → compute slot
    ///    - Unknown → check account_slots cache or use StorageSlotFinder (and cache it).
    /// 2. If layout not cached:
    ///    - Attempt to discover layout via opcode trace (Unknown when the RPC refuses the trace; a
    ///      trace that fails otherwise is not cached and is retried by the next quote)
    ///    - Go to 1.
    pub async fn compute_balance_slot<P: Provider + DebugApi>(
        &self,
        provider: &P,
        token: Address,
        account: Address,
    ) -> Result<Option<B256>, RelayError> {
        // Check if we have a cached layout
        if let Some(layout) = self.layouts.get(&token) {
            if let Some(slot) = layout.compute_slot(account) {
                return Ok(Some(slot));
            }
            // Unknown layout - check cache or discover slot
            if let Some(slot) = self.account_slots.get(&(token, account)) {
                return Ok(Some(*slot));
            }
            return self.discover_unknown_slot(provider, token, account).await;
        }

        debug!(token = %token, "Discovering layout for new token");
        self.discover_layout_and_compute_slot(provider, token, account).await
    }

    /// Discover layout for a token and compute the slot for an account.
    async fn discover_layout_and_compute_slot<P: Provider + DebugApi>(
        &self,
        provider: &P,
        token: Address,
        account: Address,
    ) -> Result<Option<B256>, RelayError> {
        let layout = match BalanceLayout::discover(provider, token).await? {
            Discovery::Settled(layout) => {
                self.layouts.insert(token, layout.clone());
                layout
            }
            // Not cached, so the next quote for this token traces again.
            Discovery::Unsettled => BalanceLayout::Unknown,
        };

        // Now find the slot
        if let Some(slot) = layout.compute_slot(account) {
            Ok(Some(slot))
        } else {
            self.discover_unknown_slot(provider, token, account).await
        }
    }

    /// Discover a slot for an unknown layout using StorageSlotFinder and caches it.
    async fn discover_unknown_slot<P: Provider>(
        &self,
        provider: &P,
        token: Address,
        account: Address,
    ) -> Result<Option<B256>, RelayError> {
        let Some(slot) = StorageSlotFinder::balance_of(provider, token, account)
            // There's an issue with the `eth_createAccesslist` endpoint on at least polygon and BSC
            // where a regular request fails with
            //
            // > failed to apply transaction:
            // > 0x87321d84b5a1d6d4edfa02c729ba5784c8ea88a4fd3a0bb7de4441054c9c61c3 err:
            // > insufficient funds for gas * price + value: address
            // > 0x0000000000000000000000000000000000000000 have 99214501874407965562016 want
            // > 922337203685477580700000000
            //
            // A workaround for this is setting the gas limit field, a `balanceOf` call usually
            // consumes ~31k gas, so 100k should always be sufficient
            .with_request(TransactionRequest::default().gas_limit(100_000))
            .find_slot()
            .await?
        else {
            return Ok(None);
        };

        self.account_slots.insert((token, account), slot);
        Ok(Some(slot))
    }

    /// Check if we have a mapping calculation for a token.
    pub fn has_token(&self, token: Address) -> bool {
        self.layouts.contains_key(&token)
    }

    /// Check if a token has an unknown layout.
    pub fn is_unknown(&self, token: Address) -> bool {
        self.layouts.get(&token).is_none_or(|layout| matches!(*layout, BalanceLayout::Unknown))
    }
}

/// Outcome of a layout discovery.
#[derive(Debug)]
enum Discovery {
    /// The layout is known for good and can be cached for the token.
    Settled(BalanceLayout),
    /// The layout trace failed for a reason that may pass, so this quote finds its slot per
    /// account and a later quote traces again.
    Unsettled,
}

/// Whether an RPC refused the default struct-logger trace for good: the method is missing, or
/// the node demands a named tracer (Rise: `missing field tracer`). Anything else, such as a
/// timeout or a node behind on blocks, may pass on the next call.
fn is_tracer_refusal(err: &TransportError) -> bool {
    let Some(payload) = err.as_error_resp() else { return false };
    let data = payload.data.as_ref().map(|data| data.get()).unwrap_or_default();
    let message = payload.message.to_lowercase();
    payload.code == -32601
        || message.contains("method not supported")
        || message.contains("unsupported method")
        || (payload.code == -32602 && data.contains("missing field `tracer`"))
}

/// Storage layout schemes for ERC20 balance mappings.
#[derive(Debug, Clone)]
enum BalanceLayout {
    /// Known layout: keccak256(prefix || address || suffix)
    Known { prefix: Vec<u8>, suffix: Vec<u8> },
    /// Unknown layout - must use StorageSlotFinder for each account
    Unknown,
}

impl BalanceLayout {
    /// Discover the storage layout for an ERC20 token.
    ///
    /// First uses StorageSlotFinder to find the actual slot, then traces to find the layout
    /// pattern.
    async fn discover<P: Provider + DebugApi>(
        provider: &P,
        token_address: Address,
    ) -> Result<Discovery, RelayError> {
        let eoa = Address::random();

        // Use StorageSlotFinder to find the actual storage slot
        let Some(actual_slot) = StorageSlotFinder::balance_of(provider, token_address, eoa)
            .with_request(TransactionRequest::default().gas_limit(100_000))
            .find_slot()
            .await?
        else {
            return Ok(Discovery::Settled(Self::Unknown));
        };

        // Now trace to find the KECCAK256 operation and extract the layout
        let tx = TransactionRequest::default()
            .to(token_address)
            .input(balanceOfCall { eoa }.abi_encode().into())
            .gas_limit(100_000);

        let trace_options = GethDebugTracingCallOptions {
            tracing_options: GethDebugTracingOptions {
                config: alloy::rpc::types::trace::geth::GethDefaultTracingOptions {
                    enable_memory: Some(true),
                    disable_stack: Some(false),
                    disable_storage: Some(false),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        debug!(token = %token_address, slot = %actual_slot, "Tracing to find layout pattern");

        // Some RPCs refuse the default struct-logger trace (Rise accepts only named tracers on
        // some backends). StorageSlotFinder per account still finds the slot, so a failed trace
        // costs speed, not the quote. Only a refusal settles the token on that path; any other
        // failure is retried by the next quote.
        let trace = match provider.debug_trace_call(tx, BlockId::latest(), trace_options).await {
            Ok(trace) => trace,
            Err(err) if is_tracer_refusal(&err) => {
                warn!(
                    token = %token_address,
                    %err,
                    "Layout trace refused, finding balance slots per account"
                );
                return Ok(Discovery::Settled(Self::Unknown));
            }
            Err(err) => {
                warn!(
                    token = %token_address,
                    %err,
                    "Layout trace failed, finding this balance slot per account and retrying later"
                );
                return Ok(Discovery::Unsettled);
            }
        };

        if let GethTrace::Default(frame) = trace {
            let struct_logs = frame.struct_logs;

            for (i, log) in struct_logs.iter().enumerate() {
                let Some(stack) = &log.stack else { continue };
                let Some(memory) = &log.memory else { continue };
                let Some(next_log) = struct_logs.get(i + 1) else { continue };
                let Some(next_stack) = &next_log.stack else { continue };

                if log.op.as_ref() != "KECCAK256"
                    || stack.len() < 2
                    || next_stack.is_empty()
                    || actual_slot != B256::from(next_stack[next_stack.len() - 1])
                {
                    continue;
                }

                // Extract the input that was hashed
                let offset = stack[stack.len() - 1].to::<usize>();
                let length = stack[stack.len() - 2].to::<usize>();

                // Convert memory from hex strings to bytes
                let mut mem_bytes = Vec::new();
                for word in memory {
                    if let Ok(bytes) = alloy::hex::decode(word) {
                        mem_bytes.extend_from_slice(&bytes);
                    }
                }

                if offset + length > mem_bytes.len() {
                    continue;
                }

                let input = &mem_bytes[offset..offset + length];

                // Find where the address appears in the input
                let address_bytes = eoa.as_slice();

                if let Some(pos) = input.windows(20).position(|w| w == address_bytes) {
                    let prefix = input[..pos].to_vec();
                    let suffix = input[pos + 20..].to_vec();

                    debug!(
                        token = %token_address,
                        prefix = %alloy::hex::encode(&prefix),
                        suffix = %alloy::hex::encode(&suffix),
                        "Found mapping layout pattern"
                    );

                    return Ok(Discovery::Settled(Self::Known { prefix, suffix }));
                }
            }
        }

        debug!(token = %token_address, "Could not find mapping pattern in trace");
        Ok(Discovery::Settled(Self::Unknown))
    }

    /// Compute the storage slot for a given account address.
    /// For unknown layouts, returns None.
    fn compute_slot(&self, account: Address) -> Option<B256> {
        match self {
            BalanceLayout::Known { prefix, suffix } => {
                let mut data = Vec::with_capacity(prefix.len() + 20 + suffix.len());
                data.extend_from_slice(prefix);
                data.extend_from_slice(account.as_slice());
                data.extend_from_slice(suffix);
                Some(keccak256(&data))
            }
            BalanceLayout::Unknown => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AssetDescriptor, AssetUid};
    use alloy::{
        contract::StorageSlotFinder,
        primitives::{U256, address},
        providers::ProviderBuilder,
        rpc::types::state::{AccountOverride, StateOverridesBuilder},
    };
    use std::collections::HashMap;

    #[tokio::test]
    async fn test_comprehensive_erc20_mapping_discovery() {
        let provider = ProviderBuilder::new()
            .connect("https://eu-central-mainnet.rpc.ithaca.xyz")
            .await
            .unwrap();

        // Create Assets with all test tokens
        let assets = Assets::new(HashMap::from_iter([
            (
                AssetUid::new("USDT".to_string()),
                AssetDescriptor {
                    address: address!("dAC17F958D2ee523a2206206994597C13D831ec7"),
                    decimals: 6,
                    fee_token: true,
                    interop: true,
                },
            ),
            (
                AssetUid::new("USDC".to_string()),
                AssetDescriptor {
                    address: address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
                    decimals: 6,
                    fee_token: true,
                    interop: true,
                },
            ),
            (
                AssetUid::new("DAI".to_string()),
                AssetDescriptor {
                    address: address!("6B175474E89094C44Da98b954EedeAC495271d0F"),
                    decimals: 18,
                    fee_token: true,
                    interop: true,
                },
            ),
        ]));

        // Initialize tracker with all tokens
        let tracker = Erc20Slots::new(&provider, &assets).await.expect("Should initialize tracker");

        // Test addresses to use for verification
        let test_addresses = vec![
            Address::ZERO,
            address!("0000000000000000000000000000000000000001"),
            address!("1234567890123456789012345678901234567890"),
        ];

        // Test tokens
        let tokens = [
            (address!("dAC17F958D2ee523a2206206994597C13D831ec7"), "USDT"),
            (address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"), "USDC"),
            (address!("6B175474E89094C44Da98b954EedeAC495271d0F"), "DAI"),
        ];

        // Verify all tokens discovered with proper layout (not Unknown)
        for (token_address, name) in &tokens {
            assert!(!tracker.is_unknown(*token_address), "{} should not be Unknown", name);
        }

        for (token_address, name) in tokens {
            // Verify slot computation matches StorageSlotFinder
            for test_addr in &test_addresses {
                let tracker_slot = tracker
                    .compute_balance_slot(&provider, token_address, *test_addr)
                    .await
                    .unwrap()
                    .unwrap_or_else(|| panic!("Should compute slot for {}", name));

                let slot_from_finder =
                    StorageSlotFinder::balance_of(&provider, token_address, *test_addr)
                        .with_request(TransactionRequest::default().gas_limit(100_000))
                        .find_slot()
                        .await
                        .expect("StorageSlotFinder should work")
                        .expect("Should find slot");

                assert_eq!(
                    slot_from_finder, tracker_slot,
                    "{}: Tracker slot should match StorageSlotFinder for address {:?}",
                    name, test_addr
                );
            }

            //  Test state override with tracker-computed slot
            let test_account = test_addresses[2];
            let slot = tracker
                .compute_balance_slot(&provider, token_address, test_account)
                .await
                .unwrap()
                .expect("Should compute slot");

            // Create state override to set balance
            let decimals = if name == "USDT" || name == "USDC" { 6 } else { 18 };
            let balance_value = U256::from(1337u64) * U256::from(10u64).pow(U256::from(decimals));

            let call_data = balanceOfCall { eoa: test_account }.abi_encode();
            let tx = TransactionRequest::default().to(token_address).input(call_data.into());

            let result = provider
                .call(tx)
                .overrides(
                    StateOverridesBuilder::default()
                        .append(
                            token_address,
                            AccountOverride::default()
                                .with_state_diff([(slot, B256::from(balance_value))]),
                        )
                        .build(),
                )
                .await
                .expect("Call should succeed with state override");

            let returned_balance = U256::from_be_slice(&result);
            assert_eq!(
                returned_balance, balance_value,
                "{}: State override balance should match",
                name
            );
        }
    }

    /// ENG-417: some of Rise's RPC backends refuse the default struct-logger trace (`missing
    /// field tracer`), about half of the calls on 2026-12-08. Layout discovery must fall back to
    /// StorageSlotFinder instead of failing, or every Rise quote with a balance override errors
    /// out. Several fresh trackers make sure at least one discovery meets a refusing backend.
    #[tokio::test]
    #[ignore = "reads Rise mainnet over its public RPC"]
    async fn rise_assets_resolve_balance_slots_without_the_default_tracer() {
        let config = crate::config::RelayConfig::load_from_file(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/railway/relay.yaml"
        ))
        .expect("deploy config parses");
        let rise = config
            .chains
            .get(&alloy_chains::Chain::from_id(4153))
            .expect("Rise mainnet is configured");
        let provider = ProviderBuilder::new().connect(rise.endpoint.as_str()).await.unwrap();

        // A real holder of Rise USDC.e (the RiseX CollateralManager) and a fresh account.
        let accounts = [address!("2C03C7d7e2974C6599b6B108879109281ef3F818"), Address::random()];

        for _ in 0..8 {
            let tracker = Erc20Slots::new(&provider, &rise.assets).await.expect("tracker starts");
            let tokens = rise.assets.iter().map(|(_, desc)| desc.address).filter(|a| !a.is_zero());
            for token in tokens {
                assert!(tracker.has_token(token), "{token}: layout discovery did not finish");
                for account in accounts {
                    let slot = tracker
                        .compute_balance_slot(&provider, token, account)
                        .await
                        .unwrap_or_else(|err| panic!("{token}: slot lookup failed: {err}"))
                        .unwrap_or_else(|| panic!("{token}: no slot for {account}"));
                    let expected = StorageSlotFinder::balance_of(&provider, token, account)
                        .with_request(TransactionRequest::default().gas_limit(100_000))
                        .find_slot()
                        .await
                        .expect("StorageSlotFinder works on Rise")
                        .expect("StorageSlotFinder finds the slot");
                    assert_eq!(
                        slot, expected,
                        "{token}: slot for {account} differs from the finder"
                    );
                }
            }
        }
    }

    mod trace_failures {
        use super::*;
        use alloy::{
            primitives::{Bytes, U256},
            rpc::{
                json_rpc::ErrorPayload,
                types::{AccessList, AccessListItem, AccessListResult},
            },
            transports::mock::Asserter,
        };
        use serde_json::value::RawValue;

        const TOKEN: Address = address!("e436820ba0C69702c1d3E601d421c0eF38262739");
        const SLOT: B256 = B256::repeat_byte(0x42);

        /// Queues the two calls StorageSlotFinder makes: the access list, then a balanceOf with
        /// the slot overridden that returns StorageSlotFinder's marker value.
        fn queue_slot_finder(asserter: &Asserter) {
            asserter.push_success(&AccessListResult {
                access_list: AccessList(vec![AccessListItem {
                    address: TOKEN,
                    storage_keys: vec![SLOT],
                }]),
                gas_used: U256::from(31_182),
                error: None,
            });
            asserter.push_success(&Bytes::from(U256::from(1337).to_be_bytes_vec()));
        }

        /// Rise's answer to a default struct-logger trace on 2026-12-08.
        fn rise_tracer_refusal() -> ErrorPayload {
            ErrorPayload {
                code: -32602,
                message: "Invalid params".into(),
                data: Some(
                    RawValue::from_string(r#""missing field `tracer` at line 1 column 65""#.into())
                        .unwrap(),
                ),
            }
        }

        fn transient_failure() -> ErrorPayload {
            ErrorPayload { code: -32000, message: "header not found".into(), data: None }
        }

        #[test]
        fn only_a_refused_tracer_counts_as_a_refusal() {
            let resp = |payload: ErrorPayload| TransportError::ErrorResp(payload);
            assert!(is_tracer_refusal(&resp(rise_tracer_refusal())));
            assert!(is_tracer_refusal(&resp(ErrorPayload {
                code: -32601,
                message: "the method debug_traceCall does not exist/is not available".into(),
                data: None,
            })));
            assert!(is_tracer_refusal(&resp(ErrorPayload {
                code: -32000,
                message: "Method not supported".into(),
                data: None,
            })));
            assert!(!is_tracer_refusal(&resp(transient_failure())));
            assert!(!is_tracer_refusal(&resp(ErrorPayload {
                code: -32602,
                message: "Invalid params".into(),
                data: Some(RawValue::from_string(r#""invalid block number""#.into()).unwrap()),
            })));
            assert!(!is_tracer_refusal(&alloy::transports::TransportErrorKind::custom_str(
                "connection reset"
            )));
        }

        #[tokio::test]
        async fn a_refused_tracer_settles_the_token_on_per_account_slots() {
            let asserter = Asserter::new();
            let provider = ProviderBuilder::new().connect_mocked_client(asserter.clone());
            let slots = Erc20Slots::new(&provider, &Assets::new(HashMap::new())).await.unwrap();
            let account = Address::repeat_byte(1);

            queue_slot_finder(&asserter);
            asserter.push_failure(rise_tracer_refusal());
            queue_slot_finder(&asserter);
            let slot = slots.compute_balance_slot(&provider, TOKEN, account).await.unwrap();

            assert_eq!(slot, Some(SLOT));
            assert!(slots.has_token(TOKEN) && slots.is_unknown(TOKEN));
            // A later account goes straight to StorageSlotFinder: no new layout trace.
            queue_slot_finder(&asserter);
            let other = slots.compute_balance_slot(&provider, TOKEN, Address::repeat_byte(2)).await;
            assert_eq!(other.unwrap(), Some(SLOT));
            assert!(asserter.read_q().is_empty());
        }

        #[tokio::test]
        async fn a_transient_trace_failure_is_retried_by_the_next_quote() {
            let asserter = Asserter::new();
            let provider = ProviderBuilder::new().connect_mocked_client(asserter.clone());
            let slots = Erc20Slots::new(&provider, &Assets::new(HashMap::new())).await.unwrap();
            let account = Address::repeat_byte(1);

            queue_slot_finder(&asserter);
            asserter.push_failure(transient_failure());
            queue_slot_finder(&asserter);
            let slot = slots.compute_balance_slot(&provider, TOKEN, account).await.unwrap();

            // The quote still gets its slot, but the token is not settled as Unknown.
            assert_eq!(slot, Some(SLOT));
            assert!(!slots.has_token(TOKEN));

            // The next quote traces again. This time the RPC refuses the tracer outright.
            queue_slot_finder(&asserter);
            asserter.push_failure(rise_tracer_refusal());
            queue_slot_finder(&asserter);
            let again = slots.compute_balance_slot(&provider, TOKEN, account).await.unwrap();
            assert_eq!(again, Some(SLOT));
            assert!(asserter.read_q().is_empty(), "the second quote did not trace again");
            assert!(slots.has_token(TOKEN) && slots.is_unknown(TOKEN));
        }
    }
}
