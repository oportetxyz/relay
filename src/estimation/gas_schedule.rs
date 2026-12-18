//! Gas costs the quote depends on, measured from each chain's own node.
//!
//! why: forks reprice these costs on every chain's own schedule. EIP-8037 makes a new storage
//! slot cost about five times more and EIP-2780 moves the cost of an EIP-7702 authorization to
//! an empty account from 25,000 to about 235,000. Measuring them keeps quotes right on both
//! sides of a fork without a per-chain switch, and through any later repricing.

use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

use alloy::{
    eips::eip7702::Authorization,
    network::TransactionBuilder7702,
    primitives::{Address, B256, ChainId, U256, bytes},
    providers::{DynProvider, Provider},
    rpc::types::{
        TransactionRequest,
        state::{AccountOverride, StateOverridesBuilder},
    },
    signers::{SignerSync, local::PrivateKeySigner},
    transports::TransportErrorKind,
};
use tracing::{error, info, warn};

use crate::error::RelayError;

/// How often each chain's costs are measured again.
pub const GAS_SCHEDULE_REFRESH: Duration = Duration::from_secs(60);

/// Gas limit of the storage probe call.
///
/// why: under EIP-8037 the gas above the EIP-7825 cap of 2^24 goes to a state-gas reservoir
/// that `GAS` does not see. Staying well under the cap makes the probe pay state gas from the
/// gas it measures, as a relayed transaction does.
const STORAGE_PROBE_GAS: u64 = 1_000_000;

/// Runtime code of the storage probe.
///
/// It reads `GAS`, writes slot 0 (empty, so a new slot), reads `GAS`, writes slot 1 (set to 1
/// by the state override, so a change to an existing slot), reads `GAS`, and returns the three
/// readings. Both writes run the same opcodes around their `SSTORE`, and both slots are cold,
/// so the difference of the two intervals is exactly the extra cost of creating a slot.
///
/// ```text
/// 5a            GAS                 g0
/// 6001 6000 55  SSTORE(0, 1)        new slot
/// 5a            GAS                 g1
/// 6002 6001 55  SSTORE(1, 2)        existing slot
/// 5a            GAS                 g2
/// 6040 52       MSTORE(0x40, g2)
/// 6020 52       MSTORE(0x20, g1)
/// 6000 52       MSTORE(0x00, g0)
/// 6060 6000 f3  RETURN(0x00, 0x60)
/// ```
const STORAGE_PROBE_CODE: alloy::primitives::Bytes =
    bytes!("5a60016000555a60026001555a60405260205260005260606000f3");

/// Upper bound a measured cost must stay under to be believed.
///
/// why: a node that mis-executes the probe (an override it ignores, a broken estimate) must not
/// turn into a quote. Both costs sit far below this on every schedule so far.
const MAX_PLAUSIBLE_COST: u64 = 2_000_000;

/// Gas costs a quote adds on top of what the simulation measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GasSchedule {
    /// Extra cost of writing a new storage slot over changing an existing one.
    ///
    /// The simulation adds one unit to a zero fee token balance, so it sees a change to an
    /// existing slot where the transaction creates one.
    pub new_slot_surcharge: u64,
    /// Total cost of one EIP-7702 authorization whose authority is an empty account that is
    /// not the transaction sender.
    ///
    /// The simulation sets the delegation through a state override, so this cost appears only
    /// here.
    pub empty_authority: u64,
}

impl GasSchedule {
    /// Costs used before the first measurement and whenever one fails.
    ///
    /// why: the larger of the Prague/Osaka and Glamsterdam costs. Overestimating gas costs the
    /// user a slightly higher fee, underestimating makes the intent fail on chain while the
    /// relayer pays for it.
    ///
    /// Glamsterdam values: 64 state bytes × 1530 gas for a new slot (EIP-8037), and for an
    /// authorization 7,816 base + 9,000 account write + 120 × 1530 new account + 23 × 1530
    /// delegation indicator (EIP-2780).
    pub const FALLBACK: Self = Self { new_slot_surcharge: 97_920, empty_authority: 235_606 };
}

/// Shared, refreshed [`GasSchedule`] of one chain.
#[derive(Debug, Clone)]
pub struct GasScheduleHandle(Arc<RwLock<GasSchedule>>);

impl Default for GasScheduleHandle {
    fn default() -> Self {
        Self(Arc::new(RwLock::new(GasSchedule::FALLBACK)))
    }
}

impl GasScheduleHandle {
    /// The latest costs.
    pub fn get(&self) -> GasSchedule {
        *self.0.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn set(&self, schedule: GasSchedule) {
        *self.0.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = schedule;
    }

    /// Measures the chain once, then keeps measuring it every [`GAS_SCHEDULE_REFRESH`] in a
    /// background task.
    ///
    /// The first measurement is awaited so quotes start from the chain's real costs.
    pub async fn start(provider: DynProvider, chain_id: ChainId) -> Self {
        let handle = Self::default();
        handle.refresh(&provider, chain_id).await;

        let task_handle = handle.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(GAS_SCHEDULE_REFRESH);
            // The first tick fires at once and the startup measurement already ran.
            interval.tick().await;
            loop {
                interval.tick().await;
                task_handle.refresh(&provider, chain_id).await;
            }
        });

        handle
    }

    async fn refresh(&self, provider: &DynProvider, chain_id: ChainId) {
        let previous = self.get();
        let next = match measure(provider, chain_id).await {
            Ok(measured) => measured,
            Err(err) => {
                error!(
                    %chain_id,
                    %err,
                    fallback = ?GasSchedule::FALLBACK,
                    "could not measure the chain's gas schedule, quoting with the fallback costs"
                );
                GasSchedule::FALLBACK
            }
        };

        if next != previous {
            // why: a change outside startup means the chain forked or the node changed. Quotes
            // signed before it carry the old cost until they expire.
            info!(%chain_id, ?previous, ?next, "gas schedule changed");
        }
        self.set(next);
    }
}

/// Measures both costs of a [`GasSchedule`] on the chain behind `provider`.
pub async fn measure<P: Provider>(
    provider: &P,
    chain_id: ChainId,
) -> Result<GasSchedule, RelayError> {
    let (new_slot_surcharge, empty_authority) = tokio::try_join!(
        measure_new_slot_surcharge(provider),
        measure_empty_authority(provider, chain_id)
    )?;

    Ok(GasSchedule { new_slot_surcharge, empty_authority })
}

/// Runs [`STORAGE_PROBE_CODE`] at a random address through `eth_call`.
async fn measure_new_slot_surcharge<P: Provider>(provider: &P) -> Result<u64, RelayError> {
    let probe = Address::random();
    let overrides = StateOverridesBuilder::default()
        .append(
            probe,
            AccountOverride::default()
                .with_code(STORAGE_PROBE_CODE)
                .with_state_diff([(B256::with_last_byte(1), B256::with_last_byte(1))]),
        )
        .build();

    let output = provider
        .call(TransactionRequest::default().to(probe).gas_limit(STORAGE_PROBE_GAS))
        .overrides(overrides)
        .await?;

    new_slot_surcharge_from_probe(&output)
}

/// Reads the three `GAS` readings the storage probe returns.
fn new_slot_surcharge_from_probe(output: &[u8]) -> Result<u64, RelayError> {
    let [g0, g1, g2] =
        <[U256; 3] as alloy::sol_types::SolValue>::abi_decode(output).map_err(|err| {
            probe_error(format!("storage probe returned {} bytes: {err}", output.len()))
        })?;

    let new_slot = g0.checked_sub(g1);
    let existing_slot = g1.checked_sub(g2);
    let surcharge = new_slot
        .zip(existing_slot)
        .and_then(|(new_slot, existing_slot)| new_slot.checked_sub(existing_slot))
        .ok_or_else(|| {
            probe_error(format!("storage probe readings out of order: {g0} {g1} {g2}"))
        })?;

    plausible("new slot surcharge", surcharge)
}

/// Estimates the same empty call with and without an authorization from a fresh key.
///
/// why: `eth_estimateGas` prices the authorization the way the chain's current fork does. A
/// fresh key's address is an empty account and is not the sender, which is the case of an
/// account's first relayed intent. Nodes stop their estimate search within a small tolerance,
/// so the estimate with the authorization can run a little over its exact cost, while the plain
/// call to an empty account has no code to search over and comes back exact. The difference can
/// therefore overestimate the cost by that tolerance but not underestimate it.
async fn measure_empty_authority<P: Provider>(
    provider: &P,
    chain_id: ChainId,
) -> Result<u64, RelayError> {
    let authority = PrivateKeySigner::random();
    let authorization =
        Authorization { chain_id: U256::from(chain_id), address: Address::random(), nonce: 0 };
    let signature = authority
        .sign_hash_sync(&authorization.signature_hash())
        .map_err(|err| probe_error(format!("could not sign the probe authorization: {err}")))?;

    let call = TransactionRequest::default().from(Address::random()).to(Address::random());
    let (without, with) = tokio::try_join!(
        provider.estimate_gas(call.clone()),
        provider
            .estimate_gas(call.with_authorization_list(vec![authorization.into_signed(signature)])),
    )?;

    let cost = with.checked_sub(without).ok_or_else(|| {
        probe_error(format!("authorization estimate {with} is below the plain call's {without}"))
    })?;

    plausible("empty authority", U256::from(cost))
}

fn plausible(name: &str, cost: U256) -> Result<u64, RelayError> {
    match u64::try_from(cost) {
        Ok(cost) if cost > 0 && cost < MAX_PLAUSIBLE_COST => Ok(cost),
        _ => {
            warn!(%cost, name, "measured gas cost is not plausible");
            Err(probe_error(format!("{name} cost {cost} is not plausible")))
        }
    }
}

fn probe_error(message: String) -> RelayError {
    TransportErrorKind::custom_str(&message).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::sol_types::SolValue;

    fn readings(g0: u64, g1: u64, g2: u64) -> Vec<u8> {
        [U256::from(g0), U256::from(g1), U256::from(g2)].abi_encode()
    }

    #[test]
    fn prague_probe_readings_give_the_old_surcharge() {
        // 22,100 for a cold new slot, 5,000 for a cold change, plus the same 8 gas of opcodes.
        let output = readings(1_000_000, 1_000_000 - 22_108, 1_000_000 - 22_108 - 5_008);
        assert_eq!(new_slot_surcharge_from_probe(&output).unwrap(), 17_100);
    }

    #[test]
    fn glamsterdam_probe_readings_give_the_state_gas() {
        // 2,100 + 10,000 + 97,920 for a cold new slot, 2,100 + 10,000 for a cold change.
        let output = readings(1_000_000, 1_000_000 - 110_028, 1_000_000 - 110_028 - 12_108);
        assert_eq!(new_slot_surcharge_from_probe(&output).unwrap(), 97_920);
    }

    #[test]
    fn rejects_readings_a_node_could_not_have_produced() {
        assert!(new_slot_surcharge_from_probe(&readings(1, 2, 3)).is_err());
        assert!(new_slot_surcharge_from_probe(&readings(100, 90, 50)).is_err());
        assert!(new_slot_surcharge_from_probe(&[]).is_err());
    }

    /// Runs both probes against a local node on the current (Osaka) schedule.
    #[tokio::test]
    async fn measures_the_pre_glamsterdam_costs_on_anvil() {
        let provider = alloy::providers::ProviderBuilder::new().connect_anvil();
        let chain_id = provider.get_chain_id().await.unwrap();

        let schedule = measure(&provider, chain_id).await.unwrap();

        assert_eq!(schedule.new_slot_surcharge, 17_100);
        // EIP-7702's PER_EMPTY_ACCOUNT_COST, plus the estimate search's tolerance.
        assert!(
            (25_000..25_500).contains(&schedule.empty_authority),
            "empty authority cost {}",
            schedule.empty_authority
        );
    }
}
