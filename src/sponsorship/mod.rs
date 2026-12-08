//! Relay-side gas-sponsorship evaluator (Model A, zero-fee).
//!
//! Decides whether a set of calls should be sponsored (whitelist -> circuit
//! breaker -> per-subject rolling quota) and records sponsored spend after a
//! successful send. The relay's own funder pays the on-chain gas; the user's
//! intent payment is zeroed by the caller when this returns `true`.

use std::collections::{BTreeSet, HashMap};

use alloy::primitives::{Address, B256, ChainId, FixedBytes, U256};
use chrono::{DateTime, Utc};
use tracing::warn;

use crate::{
    error::StorageError,
    storage::{RelayStorage, StorageApi},
    types::{
        Call, ChainSponsorshipConfig, QuotaKey, QuotaSubject, SponsoredCost,
        SponsorshipBreakerStatus, SponsorshipConfig, SponsorshipHold, SponsorshipQuotaResponse,
    },
};

/// Starts the subject of an agent's own quota (see [`SponsorshipEvaluator::quota_user`]).
const AGENT_SUBJECT_PREFIX: &str = "agent:";

/// Evaluates gas-sponsorship policy against the usage ledger.
#[derive(Debug, Clone)]
pub struct SponsorshipEvaluator {
    base: SponsorshipConfig,
    per_chain: HashMap<ChainId, ChainSponsorshipConfig>,
    storage: RelayStorage,
}

impl SponsorshipEvaluator {
    /// Creates an evaluator from the base policy, per-chain overrides, and the
    /// usage-ledger storage.
    pub fn new(
        base: SponsorshipConfig,
        per_chain: HashMap<ChainId, ChainSponsorshipConfig>,
        storage: RelayStorage,
    ) -> Self {
        Self { base, per_chain, storage }
    }

    /// Effective policy for `chain_id` (base merged with per-chain overrides).
    fn config_for(&self, chain_id: ChainId) -> SponsorshipConfig {
        self.base.resolve(chain_id, &self.per_chain)
    }

    /// The user id the quota counts against on `chain_id`: the verified `sub`, or for an
    /// agent (a verified `azp`) under a policy with `agent_quota`, the user and agent
    /// client together, so each agent of each user has a quota apart from the user's.
    pub fn quota_user(
        &self,
        user_id: Option<&str>,
        agent: Option<&str>,
        chain_id: ChainId,
    ) -> Option<String> {
        let user = user_id?;
        match agent {
            // why Debug: it quotes and escapes both parts, so no two pairs make one subject.
            Some(agent) if self.config_for(chain_id).agent_quota => {
                Some(format!("{AGENT_SUBJECT_PREFIX}{user:?}:{agent:?}"))
            }
            _ => Some(user.to_owned()),
        }
    }

    /// The cap for `subject`: its override, else the agent or the user cap by its kind.
    fn cap(cfg: &SponsorshipConfig, subject: &str) -> U256 {
        if let Some(&cap) = cfg.quota_overrides.get(subject) {
            return U256::from(cap);
        }
        if subject.starts_with(AGENT_SUBJECT_PREFIX) {
            return cfg.per_agent_wei.unwrap_or(cfg.per_user_wei);
        }
        cfg.per_user_wei
    }

    /// The identity the per-user quota counts against, per policy. `None` means
    /// deny: `quota_key = user` but no verified userId was supplied.
    fn quota_subject(
        cfg: &SponsorshipConfig,
        eoa: Address,
        user_id: Option<&str>,
    ) -> Option<String> {
        match cfg.quota_key {
            QuotaKey::Address => Some(eoa.to_string()),
            QuotaKey::User => user_id.map(str::to_owned),
        }
    }

    /// The subject a sponsored tx on `chain_id` should be recorded against,
    /// resolved through that chain's policy. Used where the decision is made so
    /// the usage ledger keys the SAME subject it counted (address or verified
    /// user). `None` under `quota_key = user` with no verified user — in which
    /// case the tx would not have been sponsored, so nothing is recorded.
    pub fn resolve_quota_subject(
        &self,
        eoa: Address,
        user_id: Option<&str>,
        chain_id: ChainId,
    ) -> Option<QuotaSubject> {
        Self::quota_subject(&self.config_for(chain_id), eoa, user_id).map(QuotaSubject::new)
    }

    /// The subject a sponsored transaction on `chain_id` counts against, for a caller with a
    /// verified `user_id` and maybe an `agent`, through that chain's policy alone.
    pub fn subject_on(
        &self,
        eoa: Address,
        user_id: Option<&str>,
        agent: Option<&str>,
        chain_id: ChainId,
    ) -> Option<QuotaSubject> {
        let user = self.quota_user(user_id, agent, chain_id);
        self.resolve_quota_subject(eoa, user.as_deref(), chain_id)
    }

    /// The subjects a sponsored quote counts against: the request chain's, and each cost
    /// chain's whose policy names another. A cost chain whose policy names none keeps the
    /// request chain's, as every chain did before subjects were resolved per chain.
    pub fn quote_subjects(
        &self,
        eoa: Address,
        user_id: Option<&str>,
        agent: Option<&str>,
        request_chain: ChainId,
        cost_chains: impl IntoIterator<Item = ChainId>,
    ) -> Option<(QuotaSubject, Vec<(ChainId, QuotaSubject)>)> {
        let main = self.subject_on(eoa, user_id, agent, request_chain)?;
        let per_chain = cost_chains
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter_map(|chain_id| {
                Some((chain_id, self.subject_on(eoa, user_id, agent, chain_id)?))
            })
            .filter(|(_, subject)| *subject != main)
            .collect();
        Some((main, per_chain))
    }

    /// Target guard: whether every call lands on our sponsored contract set.
    /// A sponsored intent must have EVERY call target either a listed contract
    /// or a listed (contract, selector) pair. Empty call lists, or any call to
    /// an off-set target, are denied (fail-closed) — this is a necessary gate,
    /// not a quota exemption.
    fn targets_allowed(cfg: &SponsorshipConfig, calls: &[Call]) -> bool {
        !calls.is_empty()
            && calls.iter().all(|call| {
                let by_contract = cfg.whitelisted_contracts.contains(&call.to);
                let by_method = cfg
                    .whitelisted_methods
                    .get(&call.to)
                    .is_some_and(|sels| selector(&call.data).is_some_and(|s| sels.contains(&s)));
                by_contract || by_method
            })
    }

    /// Evaluate whether `calls` should be gas-sponsored on `chain_id`.
    ///
    /// Policy order (all fail-closed): `sponsor_all` escape hatch -> chain guard
    /// -> target guard -> global circuit breaker -> per-subject rolling quota.
    /// The auth layer is the only "who" check (any authenticated request is
    /// eligible); the per-user wei quota is the primary limiter.
    ///
    /// `user_id` is the verified Better Auth `sub` (from the JWT / dev hatch),
    /// used only when the policy's `quota_key = user`.
    pub async fn is_sponsored(
        &self,
        eoa: Address,
        user_id: Option<&str>,
        calls: &[Call],
        chain_id: ChainId,
    ) -> Result<bool, StorageError> {
        let cfg = self.config_for(chain_id);

        // Dev/testnet escape hatch: sponsor everything, no guard/breaker/quota.
        if cfg.sponsor_all {
            return Ok(true);
        }

        // Chain guard (fail-closed): only sponsor on chains we explicitly allow.
        if !cfg.sponsored_chains.contains(&chain_id) {
            warn!(%eoa, chain_id, "sponsorship denied: chain not in sponsored set");
            return Ok(false);
        }

        // Target guard (fail-closed): only sponsor calls to our contract set.
        // A verified identity may be let off the whitelist by policy: its
        // spend is still bounded by the per-user quota and the breaker, while
        // an anonymous caller has nothing but the target set to answer to.
        let guard_waived = cfg.verified_skips_target_guard && user_id.is_some();
        if !guard_waived && !Self::targets_allowed(&cfg, calls) {
            warn!(%eoa, chain_id, "sponsorship denied: call targets off our sponsored contract set");
            return Ok(false);
        }

        // Global circuit breaker: once the chain's rolling sponsored spend hits
        // the ceiling, deny all further sponsorship (across all users).
        let global =
            self.storage.global_sponsored_wei_in_window(chain_id, cfg.window_hours).await?;
        if global >= cfg.circuit_breaker_wei {
            warn!(%eoa, chain_id, "sponsorship denied: circuit breaker active");
            return Ok(false);
        }

        // Per-subject rolling quota (primary limiter), keyed by address or the
        // verified user id per policy. A per-subject override (e.g. the dev
        // escape-hatch identity) caps that subject tighter/looser than the
        // global `per_user_wei`.
        let Some(subject) = Self::quota_subject(&cfg, eoa, user_id) else {
            warn!(%eoa, chain_id, "sponsorship denied: quota_key=user but no verified userId");
            return Ok(false);
        };
        let cap = Self::cap(&cfg, &subject);
        let spent =
            self.storage.sponsored_wei_in_window(&subject, chain_id, cfg.window_hours).await?;
        if spent >= cap {
            // A user's subject is their account id and stays out of logs. A subject the
            // config names, such as the dev hatch, is a label.
            let subject =
                if cfg.quota_overrides.contains_key(&subject) { subject.as_str() } else { "user" };
            warn!(%eoa, chain_id, subject, %cap, %spent, "sponsorship denied: per-user quota exhausted");
            return Ok(false);
        }

        Ok(true)
    }

    /// Holds each sponsored transaction against the limits of its chain, until it settles at
    /// landing or `expires_at` passes: its expected cost against its subject's quota, and the
    /// most it can cost against the breaker. All or nothing: false means at least one is too
    /// big or does not fit, and nothing was held.
    ///
    /// A `sponsor_all` chain has no limits to hold against, so it only records the hold.
    pub async fn hold(
        &self,
        digest: B256,
        costs: impl IntoIterator<Item = (QuotaSubject, SponsoredCost)>,
        claimed: bool,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, StorageError> {
        let mut holds = Vec::new();
        for (subject, cost) in costs {
            let chain_id = cost.chain_id;
            let cfg = self.config_for(chain_id);
            if !cfg.sponsor_all && cost.gas_limit > cfg.max_gas_per_tx {
                let gas = cost.gas_limit;
                warn!(chain_id, gas, "sponsorship denied: over the gas cap per transaction");
                return Ok(false);
            }
            let (quota_cap, breaker_cap) = if cfg.sponsor_all {
                (U256::MAX, U256::MAX)
            } else {
                (Self::cap(&cfg, subject.as_str()), cfg.circuit_breaker_wei)
            };
            holds.push(SponsorshipHold {
                digest,
                chain_id,
                quota_subject: subject.as_str().to_owned(),
                amount: cost.expected.min(cost.maximum()),
                max_amount: cost.maximum(),
                expires_at,
                claimed,
                quota_cap,
                breaker_cap,
                window_hours: cfg.window_hours,
            });
        }
        self.storage.reserve_sponsorship(holds).await
    }

    /// What `wallet_sponsorshipQuota` reports: the same cap, window and ledger
    /// reads `is_sponsored` decides on, so the number a user sees is the number
    /// the relay enforces. `None` when no subject can be resolved (address
    /// mode without an account, user mode without a verified user).
    pub async fn quota_status(
        &self,
        eoa: Option<Address>,
        user_id: Option<&str>,
        chain_id: ChainId,
    ) -> Result<Option<SponsorshipQuotaResponse>, StorageError> {
        let cfg = self.config_for(chain_id);
        let subject = match cfg.quota_key {
            QuotaKey::Address => eoa.map(|a| a.to_string()),
            QuotaKey::User => user_id.map(str::to_owned),
        };
        let Some(subject) = subject else { return Ok(None) };

        let cap = Self::cap(&cfg, &subject);
        let spent =
            self.storage.sponsored_wei_in_window(&subject, chain_id, cfg.window_hours).await?;
        let held = self.storage.held_sponsorship_wei(&subject, chain_id).await?;
        let global =
            self.storage.global_sponsored_wei_in_window(chain_id, cfg.window_hours).await?;
        let resets_at = self
            .storage
            .sponsorship_window_start(&subject, chain_id, cfg.window_hours)
            .await?
            .map(|oldest| oldest as u64 + cfg.window_hours * 3600);

        Ok(Some(SponsorshipQuotaResponse {
            chain_id,
            sponsored: cfg.sponsor_all || cfg.sponsored_chains.contains(&chain_id),
            sponsor_all: cfg.sponsor_all,
            quota_key: cfg.quota_key,
            window_hours: cfg.window_hours,
            cap_wei: cap,
            spent_wei: spent,
            remaining_wei: cap.saturating_sub(spent).saturating_sub(held),
            resets_at,
            breaker: SponsorshipBreakerStatus {
                cap_wei: cfg.circuit_breaker_wei,
                spent_wei: global,
                tripped: global >= cfg.circuit_breaker_wei,
            },
        }))
    }
}

/// First 4 bytes of calldata as a selector, if present.
fn selector(data: &[u8]) -> Option<FixedBytes<4>> {
    (data.len() >= 4).then(|| FixedBytes::<4>::from_slice(&data[..4]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{storage::StorageApi, types::SponsorshipUsage};
    use alloy::primitives::{Bytes, address, map::HashSet};

    const CHAIN: ChainId = 84532; // Base Sepolia (a sponsored chain in these tests)
    const OFF_CHAIN: ChainId = 1; // Ethereum mainnet (not in the sponsored set)
    const TARGET: Address = address!("00000000000000000000000000000000000000aa");
    const OFF_TARGET: Address = address!("00000000000000000000000000000000000000bb");
    const EOA: Address = address!("00000000000000000000000000000000000000c0");
    const DEV_SUB: &str = "dev-local";
    const OTHER_CHAIN: ChainId = 8453; // Has a chain block, with no quota overrides.
    const UNLISTED_CHAIN: ChainId = 137; // Has no chain block at all.

    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl Captured {
        fn take(&self) -> String {
            String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
        }
    }

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// A policy that gates by verified user id, sponsors only `CHAIN`, and only
    /// permits calls to `TARGET`. 0.01 ETH per-user / 1 ETH global, 24h window.
    fn user_mode_cfg() -> SponsorshipConfig {
        SponsorshipConfig {
            sponsor_all: false,
            sponsored_chains: std::collections::HashSet::from([CHAIN]),
            whitelisted_contracts: HashSet::from_iter([TARGET]),
            circuit_breaker_wei: U256::from(1_000_000_000_000_000_000u128), // 1 ETH
            per_user_wei: U256::from(10_000_000_000_000_000u128),           // 0.01 ETH
            window_hours: 24,
            quota_key: QuotaKey::User,
            ..Default::default()
        }
    }

    fn evaluator(cfg: SponsorshipConfig) -> (SponsorshipEvaluator, RelayStorage) {
        let storage = RelayStorage::in_memory();
        let eval = SponsorshipEvaluator::new(cfg, HashMap::default(), storage.clone());
        (eval, storage)
    }

    use crate::types::expected_sponsored_cost;

    fn cost(expected: u64) -> SponsoredCost {
        SponsoredCost {
            chain_id: CHAIN,
            gas_limit: 1_000,
            max_fee_per_gas: 10,
            expected: U256::from(expected),
        }
    }

    // The quota counts what a transaction should cost and the breaker the most it can, and
    // an expected cost above the maximum counts as the maximum.
    #[tokio::test]
    async fn a_hold_counts_the_expected_cost_up_to_the_maximum() {
        let (eval, storage) = evaluator(user_mode_cfg());
        let subject = QuotaSubject::new(DEV_SUB.to_string());
        let until = Utc::now() + chrono::TimeDelta::minutes(1);

        let costs = [(subject.clone(), cost(300))];
        assert!(eval.hold(B256::random(), costs, false, until).await.unwrap());
        assert_eq!(storage.held_sponsorship_wei(DEV_SUB, CHAIN).await.unwrap(), U256::from(300));

        let costs = [(subject, cost(50_000))];
        assert!(eval.hold(B256::random(), costs, false, until).await.unwrap());
        assert_eq!(storage.held_sponsorship_wei(DEV_SUB, CHAIN).await.unwrap(), U256::from(10_300));
    }

    #[test]
    fn an_expected_cost_carries_a_quarter_on_top() {
        assert_eq!(expected_sponsored_cost(1_000, 8), U256::from(10_000));
    }

    fn call_to(to: Address) -> Call {
        Call { to, value: U256::ZERO, data: Bytes::from(vec![0x11, 0x22, 0x33, 0x44]) }
    }

    async fn seed(storage: &RelayStorage, subject: &str, chain_id: ChainId, wei: U256) {
        storage
            .record_sponsorship_usage(SponsorshipUsage {
                user_address: Address::ZERO,
                quota_subject: subject.to_string(),
                chain_id,
                tx_hash: format!("0x{subject}-{wei}"),
                gas_used: U256::from(1u64),
                gas_price: wei,
                eth_spent: wei,
            })
            .await
            .unwrap();
    }

    // A verified identity is let off the whitelist only when the policy says
    // so; an anonymous caller stays on it either way.
    #[tokio::test]
    async fn verified_skips_target_guard_by_policy() {
        let calls = [call_to(OFF_TARGET)];

        let (strict, _) = evaluator(user_mode_cfg());
        assert!(!strict.is_sponsored(EOA, Some(DEV_SUB), &calls, CHAIN).await.unwrap());

        let mut cfg = user_mode_cfg();
        cfg.verified_skips_target_guard = true;
        cfg.quota_key = QuotaKey::Address;
        let (relaxed, _) = evaluator(cfg);
        assert!(relaxed.is_sponsored(EOA, Some(DEV_SUB), &calls, CHAIN).await.unwrap());
        // No verified identity: the whitelist still applies.
        assert!(!relaxed.is_sponsored(EOA, None, &calls, CHAIN).await.unwrap());
        assert!(relaxed.is_sponsored(EOA, None, &[call_to(TARGET)], CHAIN).await.unwrap());
    }

    // (a) quota is tracked under the fixed dev sub, and (b) exceeding the
    // per-user wei quota flips sponsorship from allowed -> refused.
    #[tokio::test]
    async fn per_user_quota_keyed_by_dev_sub() {
        let (eval, storage) = evaluator(user_mode_cfg());
        let calls = [call_to(TARGET)];

        // Fresh dev sub within quota -> sponsored.
        assert!(eval.is_sponsored(EOA, Some(DEV_SUB), &calls, CHAIN).await.unwrap());

        // Record spend under the dev sub that reaches the 0.01 ETH per-user cap.
        seed(&storage, DEV_SUB, CHAIN, U256::from(10_000_000_000_000_000u128)).await;

        // Same dev sub is now refused (quota exhausted)...
        assert!(!eval.is_sponsored(EOA, Some(DEV_SUB), &calls, CHAIN).await.unwrap());
        // ...while a different subject is unaffected -> quota is per-subject.
        assert!(eval.is_sponsored(EOA, Some("other-user"), &calls, CHAIN).await.unwrap());
    }

    // user-mode with no verified sub is fail-closed.
    #[tokio::test]
    async fn user_mode_without_sub_denied() {
        let (eval, _s) = evaluator(user_mode_cfg());
        assert!(!eval.is_sponsored(EOA, None, &[call_to(TARGET)], CHAIN).await.unwrap());
    }

    // (c) the global circuit breaker trips once total sponsored spend across ALL
    // subjects reaches the ceiling, even for a subject with fresh personal quota.
    /// A booking replayed after a restart counts once, as the Postgres unique key makes it.
    #[tokio::test]
    async fn a_repeated_booking_counts_once() {
        let storage = RelayStorage::in_memory();
        seed(&storage, "subject", CHAIN, U256::from(5)).await;
        seed(&storage, "subject", CHAIN, U256::from(5)).await;

        let total = storage.sponsored_wei_in_window("subject", CHAIN, 24).await.unwrap();
        assert_eq!(total, U256::from(5));
    }

    #[tokio::test]
    async fn global_breaker_trips() {
        let (eval, storage) = evaluator(user_mode_cfg());
        let calls = [call_to(TARGET)];

        // Two different subjects each spend 0.6 ETH -> 1.2 ETH global >= 1 ETH cap.
        seed(&storage, "user-a", CHAIN, U256::from(600_000_000_000_000_000u128)).await;
        seed(&storage, "user-b", CHAIN, U256::from(600_000_000_000_000_000u128)).await;

        // A brand-new subject (no personal spend) is still refused by the breaker.
        assert!(!eval.is_sponsored(EOA, Some("fresh-user"), &calls, CHAIN).await.unwrap());
    }

    // (d) target/chain guard: off-set target and off-set chain are both refused,
    // fail-closed. Method-selector whitelisting is also honored.
    #[tokio::test]
    async fn target_and_chain_guards() {
        let (eval, _s) = evaluator(user_mode_cfg());

        // Off-set target contract -> denied.
        assert!(
            !eval.is_sponsored(EOA, Some(DEV_SUB), &[call_to(OFF_TARGET)], CHAIN).await.unwrap()
        );
        // Empty call list -> denied (fail-closed).
        assert!(!eval.is_sponsored(EOA, Some(DEV_SUB), &[], CHAIN).await.unwrap());
        // Allowed target but off-set chain -> denied.
        assert!(
            !eval.is_sponsored(EOA, Some(DEV_SUB), &[call_to(TARGET)], OFF_CHAIN).await.unwrap()
        );
        // A call mixing an allowed and a disallowed target -> denied (all must pass).
        assert!(
            !eval
                .is_sponsored(EOA, Some(DEV_SUB), &[call_to(TARGET), call_to(OFF_TARGET)], CHAIN)
                .await
                .unwrap()
        );
    }

    // Method-selector whitelisting: a target permitted only for a specific
    // selector is sponsored for that selector and denied for others.
    #[tokio::test]
    async fn method_selector_guard() {
        let mut cfg = user_mode_cfg();
        cfg.whitelisted_contracts = HashSet::default();
        let sel = FixedBytes::<4>::from([0x11, 0x22, 0x33, 0x44]);
        cfg.whitelisted_methods.insert(OFF_TARGET, HashSet::from_iter([sel]));
        let (eval, _s) = evaluator(cfg);

        // data starts with the whitelisted selector -> allowed.
        let ok = Call {
            to: OFF_TARGET,
            value: U256::ZERO,
            data: Bytes::from(vec![0x11, 0x22, 0x33, 0x44, 0x99]),
        };
        assert!(eval.is_sponsored(EOA, Some(DEV_SUB), &[ok], CHAIN).await.unwrap());

        // different selector on the same target -> denied.
        let bad = Call {
            to: OFF_TARGET,
            value: U256::ZERO,
            data: Bytes::from(vec![0xde, 0xad, 0xbe, 0xef]),
        };
        assert!(!eval.is_sponsored(EOA, Some(DEV_SUB), &[bad], CHAIN).await.unwrap());
    }

    // sponsor_all bypasses every guard (dev/testnet escape hatch preserved).
    #[tokio::test]
    async fn sponsor_all_bypasses_guards() {
        let mut cfg = user_mode_cfg();
        cfg.sponsor_all = true;
        let (eval, _s) = evaluator(cfg);
        // off-set target, off-set chain, no sub -> still sponsored.
        assert!(eval.is_sponsored(EOA, None, &[call_to(OFF_TARGET)], OFF_CHAIN).await.unwrap());
    }

    // A per-subject override caps that subject TIGHTER than the global
    // per_user_wei: the dev sub is refused at its override cap while a normal
    // sub at the same spend (below the global cap) is still sponsored.
    #[tokio::test]
    async fn override_caps_subject_below_global() {
        let mut cfg = user_mode_cfg(); // global per_user_wei = 0.01 ETH
        // dev-local: tight 0.001 ETH cap.
        cfg.quota_overrides.insert(DEV_SUB.to_string(), 1_000_000_000_000_000u128);
        let (eval, storage) = evaluator(cfg);
        let calls = [call_to(TARGET)];

        // Fresh dev sub within its tight cap -> sponsored.
        assert!(eval.is_sponsored(EOA, Some(DEV_SUB), &calls, CHAIN).await.unwrap());

        // Spend 0.001 ETH under dev-local (== override cap, still << 0.01 global).
        seed(&storage, DEV_SUB, CHAIN, U256::from(1_000_000_000_000_000u128)).await;

        // dev-local now refused by its own override...
        assert!(!eval.is_sponsored(EOA, Some(DEV_SUB), &calls, CHAIN).await.unwrap());
        // ...but a normal sub at the same 0.001 ETH spend is still sponsored,
        // because it uses the 0.01 ETH global cap (no override).
        seed(&storage, "normal-user", CHAIN, U256::from(1_000_000_000_000_000u128)).await;
        assert!(eval.is_sponsored(EOA, Some("normal-user"), &calls, CHAIN).await.unwrap());
    }

    // Caps are in each chain's native unit, so a chain can raise one subject's cap
    // without moving that subject on any other chain, or any other subject on its own.
    #[tokio::test]
    async fn chain_override_replaces_only_its_subject_on_its_chain() {
        const GLOBAL_CAP: u128 = 1_000;
        const CHAIN_CAP: u128 = 5_000;
        const OTHER_SUB: &str = "other-capped";

        let mut cfg = user_mode_cfg();
        cfg.quota_overrides.insert(DEV_SUB.to_string(), GLOBAL_CAP);
        cfg.quota_overrides.insert(OTHER_SUB.to_string(), GLOBAL_CAP);
        let chain_block = ChainSponsorshipConfig {
            quota_overrides: HashMap::from([(DEV_SUB.to_string(), CHAIN_CAP)]),
            ..Default::default()
        };
        let chain_without_override = ChainSponsorshipConfig::default();
        let storage = RelayStorage::in_memory();
        let eval = SponsorshipEvaluator::new(
            cfg,
            HashMap::from([(CHAIN, chain_block), (OTHER_CHAIN, chain_without_override)]),
            storage.clone(),
        );
        let calls = [call_to(TARGET)];

        // Past the global cap, inside the chain's: sponsored, and the status agrees.
        seed(&storage, DEV_SUB, CHAIN, U256::from(GLOBAL_CAP)).await;
        assert!(eval.is_sponsored(EOA, Some(DEV_SUB), &calls, CHAIN).await.unwrap());
        let status = eval.quota_status(None, Some(DEV_SUB), CHAIN).await.unwrap().unwrap();
        assert_eq!(status.cap_wei, U256::from(CHAIN_CAP));

        // At the chain's cap: refused.
        seed(&storage, DEV_SUB, CHAIN, U256::from(CHAIN_CAP - GLOBAL_CAP)).await;
        assert!(!eval.is_sponsored(EOA, Some(DEV_SUB), &calls, CHAIN).await.unwrap());

        // A subject the chain does not name keeps the global entry there.
        let status = eval.quota_status(None, Some(OTHER_SUB), CHAIN).await.unwrap().unwrap();
        assert_eq!(status.cap_wei, U256::from(GLOBAL_CAP));

        // Other chains keep the global entry, with or without a block of their own.
        for chain in [OTHER_CHAIN, UNLISTED_CHAIN] {
            let status = eval.quota_status(None, Some(DEV_SUB), chain).await.unwrap().unwrap();
            assert_eq!(status.cap_wei, U256::from(GLOBAL_CAP));
        }
    }

    /// Refuses `subject` and returns what was logged. A log site caches whether anyone is
    /// listening when first used, and a test beside this one can finish doing that with no
    /// subscriber installed, after ours went in. So rebuild the cache and try again for a
    /// moment; a refusal that is not logged at this level still comes back empty.
    async fn refusal_log(
        eval: &SponsorshipEvaluator,
        subject: &str,
        captured: &Captured,
    ) -> String {
        for _ in 0..100 {
            tracing::callsite::rebuild_interest_cache();
            let calls = [call_to(TARGET)];
            assert!(!eval.is_sponsored(EOA, Some(subject), &calls, CHAIN).await.unwrap());
            let logged = captured.take();
            if !logged.is_empty() {
                return logged;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        String::new()
    }

    // An operator reading the default logs must be able to tell a spent quota from any
    // other refusal, and which cap it hit. A real user's subject stays out of them.
    #[tokio::test]
    async fn quota_refusal_is_logged_with_cap_and_spend() {
        let mut cfg = user_mode_cfg();
        cfg.quota_overrides.insert(DEV_SUB.to_string(), 700);
        let cap = cfg.per_user_wei;
        let (eval, storage) = evaluator(cfg);
        const REAL_SUB: &str = "someones-account-id";

        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(captured.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        seed(&storage, DEV_SUB, CHAIN, U256::from(900)).await;
        let dev = refusal_log(&eval, DEV_SUB, &captured).await;
        for field in ["subject=\"dev-local\"", "chain_id=84532", "cap=700", "spent=900"] {
            assert!(dev.contains(field), "{field} missing from {dev}");
        }

        seed(&storage, REAL_SUB, CHAIN, cap).await;
        let user = refusal_log(&eval, REAL_SUB, &captured).await;
        assert!(user.contains("subject=\"user\""), "{user}");
        assert!(user.contains(&format!("cap={cap}")), "{user}");
        assert!(!user.contains(REAL_SUB), "{user}");
    }

    // The dev-hatch identity is NOT a gating bypass: a VerifiedSub(dev) request
    // still flows through the chain guard, target guard, and global breaker.
    #[tokio::test]
    async fn dev_sub_still_fully_gated() {
        let mut cfg = user_mode_cfg();
        cfg.quota_overrides.insert(DEV_SUB.to_string(), 1_000_000_000_000_000u128);
        let (eval, storage) = evaluator(cfg);

        // Chain guard + target guard still reject the dev sub.
        assert!(
            !eval.is_sponsored(EOA, Some(DEV_SUB), &[call_to(OFF_TARGET)], CHAIN).await.unwrap()
        );
        assert!(
            !eval.is_sponsored(EOA, Some(DEV_SUB), &[call_to(TARGET)], OFF_CHAIN).await.unwrap()
        );

        // Global breaker still stops the dev sub, even with fresh personal quota.
        seed(&storage, "user-a", CHAIN, U256::from(600_000_000_000_000_000u128)).await;
        seed(&storage, "user-b", CHAIN, U256::from(600_000_000_000_000_000u128)).await;
        assert!(!eval.is_sponsored(EOA, Some(DEV_SUB), &[call_to(TARGET)], CHAIN).await.unwrap());
    }

    /// The user mode policy with agents on quotas of their own, each capped at `agent_cap`.
    fn agent_mode(agent_cap: Option<u128>) -> (SponsorshipEvaluator, RelayStorage) {
        let mut cfg = user_mode_cfg();
        cfg.agent_quota = true;
        cfg.per_agent_wei = agent_cap.map(U256::from);
        evaluator(cfg)
    }

    const USER: &str = "user-1";
    const AGENT: &str = "onramp-mcp";

    // An agent spends from its own quota and the phone from the user's, each to its own cap,
    // and neither moves the other.
    #[tokio::test]
    async fn phone_and_agent_count_apart() {
        let (eval, storage) = agent_mode(None);
        let calls = [call_to(TARGET)];
        let cap = user_mode_cfg().per_user_wei;
        let agent = eval.quota_user(Some(USER), Some(AGENT), CHAIN).unwrap();
        assert_ne!(agent, USER);

        seed(&storage, &agent, CHAIN, cap).await;
        assert!(!eval.is_sponsored(EOA, Some(&agent), &calls, CHAIN).await.unwrap());
        assert!(eval.is_sponsored(EOA, Some(USER), &calls, CHAIN).await.unwrap());

        let (eval, storage) = agent_mode(None);
        seed(&storage, USER, CHAIN, cap).await;
        assert!(!eval.is_sponsored(EOA, Some(USER), &calls, CHAIN).await.unwrap());
        assert!(eval.is_sponsored(EOA, Some(&agent), &calls, CHAIN).await.unwrap());
    }

    // Unset, an agent's cap is the user's; set, it is the agent's own, in the decision, the
    // hold and the status alike. The breaker still counts an agent's spend.
    #[tokio::test]
    async fn an_agent_has_its_own_cap_under_the_breaker() {
        let (eval, _) = agent_mode(None);
        let agent = eval.quota_user(Some(USER), Some(AGENT), CHAIN).unwrap();
        let status = eval.quota_status(None, Some(&agent), CHAIN).await.unwrap().unwrap();
        assert_eq!(status.cap_wei, user_mode_cfg().per_user_wei);

        let (eval, storage) = agent_mode(Some(1_000));
        let until = Utc::now() + chrono::TimeDelta::minutes(1);
        let status = eval.quota_status(None, Some(&agent), CHAIN).await.unwrap().unwrap();
        assert_eq!(status.cap_wei, U256::from(1_000));
        let over = |subject: &str| [(QuotaSubject::new(subject), cost(1_001))];
        assert!(!eval.hold(B256::random(), over(&agent), false, until).await.unwrap());
        assert!(eval.hold(B256::random(), over(USER), false, until).await.unwrap());

        seed(&storage, &agent, CHAIN, U256::from(1_000)).await;
        assert!(!eval.is_sponsored(EOA, Some(&agent), &[call_to(TARGET)], CHAIN).await.unwrap());
        let status = eval.quota_status(None, Some(USER), CHAIN).await.unwrap().unwrap();
        assert_eq!(status.breaker.spent_wei, U256::from(1_000));
    }

    // One multichain quote over a chain that gives agents a quota of their own and one that
    // does not: each chain's hold lands on the subject its own policy names.
    #[tokio::test]
    async fn each_cost_chain_holds_on_its_own_subject() {
        let mut cfg = user_mode_cfg();
        cfg.sponsored_chains.insert(OTHER_CHAIN);
        let per_chain = ChainSponsorshipConfig { agent_quota: Some(true), ..Default::default() };
        let storage = RelayStorage::in_memory();
        let eval = SponsorshipEvaluator::new(
            cfg,
            HashMap::from([(OTHER_CHAIN, per_chain)]),
            storage.clone(),
        );
        let agent = eval.quota_user(Some(USER), Some(AGENT), OTHER_CHAIN).unwrap();
        assert_ne!(agent, USER);

        for (request_chain, expected_main) in [(CHAIN, USER), (OTHER_CHAIN, agent.as_str())] {
            let (main, per_chain) = eval
                .quote_subjects(EOA, Some(USER), Some(AGENT), request_chain, [CHAIN, OTHER_CHAIN])
                .unwrap();
            assert_eq!(main.as_str(), expected_main);
            let subject_on = |chain| {
                let own =
                    per_chain.iter().find_map(|(c, subject)| (*c == chain).then_some(subject));
                own.unwrap_or(&main).clone()
            };
            assert_eq!(subject_on(CHAIN).as_str(), USER);
            assert_eq!(subject_on(OTHER_CHAIN).as_str(), agent);

            let until = Utc::now() + chrono::TimeDelta::minutes(1);
            let costs = [CHAIN, OTHER_CHAIN]
                .map(|chain_id| (subject_on(chain_id), SponsoredCost { chain_id, ..cost(100) }));
            assert!(eval.hold(B256::random(), costs, false, until).await.unwrap());
        }
        for (subject, chain, expected) in [
            (USER, CHAIN, 200),
            (&agent, OTHER_CHAIN, 200),
            (USER, OTHER_CHAIN, 0),
            (&agent, CHAIN, 0),
        ] {
            let held = storage.held_sponsorship_wei(subject, chain).await.unwrap();
            assert_eq!(held, U256::from(expected), "{subject} on {chain}");
        }

        // A phone request names one subject everywhere, so nothing is added to the quote.
        let (main, per_chain) =
            eval.quote_subjects(EOA, Some(USER), None, CHAIN, [CHAIN, OTHER_CHAIN]).unwrap();
        assert_eq!((main.as_str(), per_chain.len()), (USER, 0));
    }

    // Two agents of one user, and one agent of two users, each have a quota of their own.
    #[tokio::test]
    async fn two_agents_of_one_user_count_apart() {
        let (eval, storage) = agent_mode(Some(1_000));
        let calls = [call_to(TARGET)];
        let first = eval.quota_user(Some(USER), Some(AGENT), CHAIN).unwrap();
        let second = eval.quota_user(Some(USER), Some("other-agent"), CHAIN).unwrap();
        let other_user = eval.quota_user(Some("user-2"), Some(AGENT), CHAIN).unwrap();
        assert_ne!(first, second);
        assert_ne!(first, other_user);

        seed(&storage, &first, CHAIN, U256::from(1_000)).await;
        assert!(!eval.is_sponsored(EOA, Some(&first), &calls, CHAIN).await.unwrap());
        assert!(eval.is_sponsored(EOA, Some(&second), &calls, CHAIN).await.unwrap());
        assert!(eval.is_sponsored(EOA, Some(&other_user), &calls, CHAIN).await.unwrap());
    }

    // No agent, or no policy for agents, leaves the subject the verified user as before, so
    // an agent then spends the user's own quota. No verified user has no subject either way.
    #[tokio::test]
    async fn without_the_marker_or_the_policy_the_user_counts() {
        let (on, _) = agent_mode(None);
        assert_eq!(on.quota_user(Some(USER), None, CHAIN).as_deref(), Some(USER));
        assert_eq!(on.quota_user(None, Some(AGENT), CHAIN), None);

        let (off, storage) = evaluator(user_mode_cfg());
        assert_eq!(off.quota_user(Some(USER), Some(AGENT), CHAIN).as_deref(), Some(USER));
        seed(&storage, USER, CHAIN, user_mode_cfg().per_user_wei).await;
        let agent = off.quota_user(Some(USER), Some(AGENT), CHAIN).unwrap();
        assert!(!off.is_sponsored(EOA, Some(&agent), &[call_to(TARGET)], CHAIN).await.unwrap());
    }

    // A config written before agent quotas leaves them off, on every chain.
    #[test]
    fn a_config_without_agent_fields_leaves_agent_quotas_off() {
        let cfg: SponsorshipConfig = serde_json::from_value(serde_json::json!({
            "circuit_breaker_wei": "100",
            "per_user_wei": "10",
            "window_hours": 24,
            "quota_key": "user",
        }))
        .unwrap();
        let chain: ChainSponsorshipConfig =
            serde_json::from_value(serde_json::json!({ "per_user_wei": "5" })).unwrap();
        let resolved = cfg.resolve(CHAIN, &HashMap::from([(CHAIN, chain)]));
        assert!(!cfg.agent_quota && !resolved.agent_quota);
        assert_eq!(resolved.per_agent_wei, None);
    }

    // The status endpoint reports the same cap/spend the decision path
    // enforces, plus when the oldest spend ages out of the rolling window.
    #[tokio::test]
    async fn quota_status_reports_cap_spend_and_reset() {
        let cfg = user_mode_cfg(); // per_user_wei = 0.01 ETH, breaker = 1 ETH
        let (eval, storage) = evaluator(cfg);
        let spent = U256::from(4_000_000_000_000_000u128); // 0.004 ETH
        seed(&storage, DEV_SUB, CHAIN, spent).await;
        let before = chrono::Utc::now().timestamp() as u64;

        let status = eval.quota_status(None, Some(DEV_SUB), CHAIN).await.unwrap().unwrap();

        assert!(status.sponsored && !status.sponsor_all);
        assert_eq!(status.quota_key, QuotaKey::User);
        assert_eq!(status.cap_wei, U256::from(10_000_000_000_000_000u128));
        assert_eq!(status.spent_wei, spent);
        assert_eq!(status.remaining_wei, U256::from(6_000_000_000_000_000u128));
        assert_eq!(status.breaker.spent_wei, spent);
        assert!(!status.breaker.tripped);
        let resets_at = status.resets_at.expect("something was spent");
        let window = status.window_hours * 3600;
        assert!(resets_at + 5 >= before + window && resets_at <= before + window + 5);

        // Nothing spent: no reset time, full cap remaining.
        let fresh = eval.quota_status(None, Some("someone-else"), CHAIN).await.unwrap().unwrap();
        assert_eq!(fresh.resets_at, None);
        assert_eq!(fresh.remaining_wei, fresh.cap_wei);

        // User mode with no verified user has no subject to report on.
        assert!(eval.quota_status(Some(EOA), None, CHAIN).await.unwrap().is_none());
    }
}
