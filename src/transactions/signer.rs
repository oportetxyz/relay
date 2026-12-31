use super::{
    TransactionMonitoringHandle,
    fees::{FeeContext, FeesError, MIN_GAS_PRICE_BUMP},
    metrics::{SignerMetrics, TransactionServiceMetrics},
    transaction::{
        PendingTransaction, RelayTransaction, TransactionFailureReason, TransactionStatus, TxId,
    },
};
use crate::{
    asset::AssetInfoServiceHandle,
    config::{FeeConfig, TransactionServiceConfig},
    error::StorageError,
    signers::DynSigner,
    storage::{LockLiquidityInput, RelayStorage, StorageApi},
    transactions::{
        PullGasState,
        asset_diffs::{DIFF_RETRY_DELAYS, landed_asset_diffs},
        transaction::RelayTransactionKind,
    },
    transport::error::TransportErrExt,
    types::{
        IFunder, ORCHESTRATOR_NO_ERROR,
        OrchestratorContract::{self, IntentExecuted},
        SponsorshipUsage, generate_cast_call_command,
    },
};
use alloy::{
    consensus::{Transaction, TxEip1559, TxEnvelope, TypedTransaction},
    eips::{BlockId, Encodable2718, eip1559::Eip1559Estimation},
    network::{Ethereum, EthereumWallet, NetworkWallet},
    primitives::{Address, B256, Bytes, U256, uint},
    providers::{
        DynProvider, PendingTransactionError, Provider, utils::EIP1559_FEE_ESTIMATION_PAST_BLOCKS,
    },
    rpc::types::{TransactionReceipt, TransactionRequest},
    sol_types::SolCall,
    transports::{RpcError, TransportErrorKind, TransportResult},
};
use alloy_chains::Chain;
use chrono::Utc;
use eyre::{OptionExt, WrapErr};
use futures_util::{
    StreamExt, future::try_join_all, lock::Mutex, stream::FuturesUnordered, try_join,
};
use metrics::gauge;
use opentelemetry::trace::{SpanKind, TraceContextExt};
use std::{
    collections::BTreeSet,
    fmt::Display,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::{sync::mpsc, task::JoinSet};
use tracing::{Level, Span, debug, error, info, instrument, span, warn};
use tracing_futures::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Lower bound of gas a signer should be able to afford before getting paused until being funded.
pub const MIN_SIGNER_GAS: U256 = uint!(10_000_000_U256);

/// Amount to top up when pulling gas, by default this multiplies the minimum signer balance by 3.
pub const TOP_UP_MULTIPLIER: u64 = 3;

/// Errors that may occur while sending a transaction.
#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    /// The intent reverted when trying transaction.
    #[error("intent reverted: {revert_reason}")]
    IntentRevert {
        /// The error code returned by the orchestrator.
        revert_reason: Bytes,
    },

    /// The transaction was dropped.
    #[error("transaction was dropped")]
    TxDropped,

    /// The transaction timed out while waiting for confirmation.
    #[error("timed out while waiting for confirmation")]
    TxTimeout,

    /// The growth of the gas fees exceeded the amount we are ready to pay
    #[error("transaction underpriced: {0}")]
    FeesTooHigh(#[from] FeesError),

    /// Error occurred while signing transaction.
    #[error(transparent)]
    Sign(#[from] alloy::signers::Error),

    /// RPC error.
    #[error(transparent)]
    Rpc(#[from] RpcError<TransportErrorKind>),

    /// Storage error.
    #[error(transparent)]
    Storage(#[from] StorageError),

    /// ABI decoding error.
    #[error(transparent)]
    Abi(#[from] alloy::sol_types::Error),

    /// Other errors.
    #[error(transparent)]
    Other(#[from] Box<dyn std::error::Error + Send + Sync + 'static>),
}

impl From<PendingTransactionError> for SignerError {
    fn from(value: PendingTransactionError) -> Self {
        match value {
            PendingTransactionError::TransportError(err) => Self::Rpc(err),
            err => Self::Other(Box::new(err)),
        }
    }
}

/// Messages accepted by the [`Signer`].
#[derive(Debug, Clone)]
pub enum SignerMessage {
    /// Message to send a transaction.
    SendTransaction(RelayTransaction),
}

/// Event emitted by the [`Signer`].
#[derive(Debug)]
pub enum SignerEvent {
    /// Status update for a transaction.
    TransactionStatus(TxId, TransactionStatus),
    /// Pauses a signer.
    PauseSigner(SignerId),
    /// Reactivates a signer
    ReActive(SignerId),
}

/// State of [`Signer`].
#[derive(Debug)]
pub struct SignerInner {
    /// The unique identifier of this signer service.
    id: SignerId,
    /// Provider used by the signer.
    provider: DynProvider,
    /// Inner [`EthereumWallet`] used to sign transactions.
    wallet: EthereumWallet,
    /// Cached chain id of the provider.
    chain_id: u64,
    /// Estimated block time.
    block_time: Duration,
    /// Nonce of this signer.
    nonce: Mutex<u64>,
    /// Channel to send signer events to.
    events_tx: mpsc::UnboundedSender<SignerEvent>,
    /// Underlying storage.
    storage: RelayStorage,
    /// Metrics of the parent transaction service.
    metrics: SignerMetrics,
    /// Whether the signer is paused.
    paused: AtomicBool,
    /// Configuration for the service.
    config: TransactionServiceConfig,
    /// Handle for monitoring pending transactions.
    monitor: TransactionMonitoringHandle,
    /// Funder contract address
    funder: Address,
    /// Fee settings for the network this signer supports.
    fees: FeeConfig,
    /// Handle to the asset info service.
    asset_info: AssetInfoServiceHandle,
    /// Signers of this chain whose nonce has stopped moving, shared with the service handle.
    stalled_signers: StalledSigners,
}

/// How many times a receipt is read before the read counts as failed.
const RECEIPT_READ_ATTEMPTS: u32 = 3;

/// Waits between attempts to store a confirmed transaction, about 16s in total.
const CONFIRMATION_RETRY_DELAYS: [Duration; 6] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
];

/// A signer responsible for signing and sending transactions on a _single_ network.
#[derive(Debug, Clone, derive_more::Deref)]
pub struct Signer {
    #[deref]
    inner: Arc<SignerInner>,
}

impl Signer {
    /// Creates a new [`Signer`].
    #[expect(clippy::too_many_arguments)]
    pub async fn new(
        id: SignerId,
        provider: DynProvider,
        signer: DynSigner,
        storage: RelayStorage,
        events_tx: mpsc::UnboundedSender<SignerEvent>,
        tx_metrics: Arc<TransactionServiceMetrics>,
        config: TransactionServiceConfig,
        monitor: TransactionMonitoringHandle,
        funder: Address,
        fees: FeeConfig,
        asset_info: AssetInfoServiceHandle,
        stalled_signers: StalledSigners,
    ) -> eyre::Result<Self> {
        let address = signer.address();
        let wallet = EthereumWallet::new(signer.0);

        // fetch account info
        let (nonce, chain_id, latest) = tokio::try_join!(
            provider.get_transaction_count(address).pending(),
            provider.get_chain_id(),
            provider.get_block(BlockId::latest())
        )?;

        // Heuristically estimate the block time.
        let estimated_block_time = {
            let latest = latest.ok_or_eyre("couldn't fetch latest block")?;
            let length = 1000.min(latest.header.number - 1);
            let start = provider
                .get_block(BlockId::number(latest.header.number - length))
                .await?
                .ok_or_eyre("couldn't fetch block to estimate block time")?;

            Duration::from_millis(
                1000 * (latest.header.timestamp - start.header.timestamp) / length,
            )
        };

        // Populate a metric once with the estimated block time. This does not need to be updated
        // multiple times so we have no need for the gauge later
        let block_time_metric = gauge!("estimated_block_time", "chain_id" => chain_id.to_string());
        block_time_metric.set(estimated_block_time);

        let inner = SignerInner {
            id,
            provider,
            wallet,
            chain_id,
            block_time: estimated_block_time,
            nonce: Mutex::new(nonce),
            events_tx,
            storage,
            metrics: SignerMetrics::new(tx_metrics, address, chain_id),
            paused: AtomicBool::new(false),
            config,
            monitor,
            funder,
            fees,
            asset_info,
            stalled_signers,
        };
        Ok(Self { inner: Arc::new(inner) })
    }

    /// Returns the id of this [`Signer`].
    pub fn id(&self) -> SignerId {
        self.id
    }

    /// Returns the signer address.
    pub fn address(&self) -> Address {
        NetworkWallet::<Ethereum>::default_signer_address(&self.wallet)
    }

    /// Returns the chain id.
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Emits an event.
    fn emit_event(&self, event: SignerEvent) {
        let _ = self.events_tx.send(event);
    }

    /// Returns whether the signer is paused.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    /// Sends a transaction status update.
    #[instrument(skip_all)]
    async fn update_tx_status(
        &self,
        tx: TxId,
        status: TransactionStatus,
    ) -> Result<(), StorageError> {
        self.storage.write_transaction_status(tx, &status).await?;
        self.emit_event(SignerEvent::TransactionStatus(tx, status));

        Ok(())
    }

    /// Estimates the [`Eip1559Estimation`] with the configured settings.
    ///
    /// See also [`FeeConfig::adjusted_eip1559_estimation`]
    async fn estimate_eip1559_fees(&self) -> TransportResult<Eip1559Estimation> {
        let fees = self.provider.estimate_eip1559_fees().await?;
        let adjusted_fees = self.fees.adjusted_eip1559_estimation(fees);
        self.metrics.max_fee_per_gas.record(adjusted_fees.max_fee_per_gas as f64);
        self.metrics.max_priority_fee_per_gas.record(adjusted_fees.max_priority_fee_per_gas as f64);
        Ok(adjusted_fees)
    }

    /// Stores the outcome of a confirmed transaction. Every step is safe to repeat.
    async fn store_confirmation(
        &self,
        tx: &PendingTransaction,
        receipt: &TransactionReceipt,
    ) -> Result<(), StorageError> {
        // why: first, so that a failure or a restart leaves the pending row in place, and the
        // ledger drops repeats by hash.
        self.book_sponsored_spend(&tx.tx, receipt).await?;

        self.update_tx_status(tx.id(), TransactionStatus::Confirmed(Box::new(receipt.clone())))
            .await?;
        self.storage.remove_pending_transaction(tx.id()).await
    }

    /// Invoked when a transaction is confirmed.
    #[instrument(skip_all)]
    async fn on_confirmed_transaction(
        &self,
        tx: PendingTransaction,
        receipt: TransactionReceipt,
    ) -> Result<(), StorageError> {
        // why: nothing else retries a failed write. Once the delays run out the pending row stays
        // and this transaction is only picked up again by a restart, with its account's later
        // intents waiting behind it and no final status for anyone waiting on it.
        let mut delays = CONFIRMATION_RETRY_DELAYS.iter();
        while let Err(err) = self.store_confirmation(&tx, &receipt).await {
            let Some(delay) = delays.next() else {
                self.metrics.confirmation_write_failures.increment(1);
                return Err(err);
            };
            warn!(%err, tx_id = %tx.id(), ?delay, "failed to store a confirmation, retrying");
            tokio::time::sleep(*delay).await;
        }

        self.metrics
            .confirmation_time
            .record(Utc::now().signed_duration_since(tx.sent_at).num_milliseconds() as f64);
        self.metrics.pending.decrement(1);
        self.metrics
            .total_wait_time
            .record(Utc::now().signed_duration_since(tx.tx.received_at).num_milliseconds() as f64);

        // Spawn a task to record metrics and updated asset diffs.
        let this = self.clone();
        tokio::spawn(async move {
            let tx_hash = receipt.transaction_hash;
            let tx_id = tx.id();
            let relay_tx = tx.tx.clone();
            this.record_confirmed_metrics(tx, receipt.clone()).await;

            let Some(asset_diffs) = landed_asset_diffs(
                &this.provider,
                &this.asset_info,
                &relay_tx,
                &receipt,
                this.chain_id,
                &DIFF_RETRY_DELAYS,
            )
            .await
            else {
                return;
            };

            if let Err(e) = this.storage.store_asset_diffs(tx_id, &asset_diffs).await {
                error!(?e, ?tx_hash, "Failed to store asset diffs for confirmed transaction");
                return;
            }

            debug!(?tx_hash, "Asset diffs stored successfully");
        });

        Ok(())
    }

    /// Invoked when a transaction fails.
    #[instrument(skip_all)]
    async fn on_failed_transaction(
        &self,
        tx: TxId,
        sponsorship_hold: Option<B256>,
        err: impl TransactionFailureReason + 'static,
    ) -> Result<(), SignerError> {
        // Remove transaction from storage
        self.storage.remove_queued(tx).await?;
        self.storage.remove_pending_transaction(tx).await?;

        // It never landed, so the relay paid nothing.
        if let Some(digest) = sponsorship_hold {
            self.storage.release_sponsorship(digest, self.chain_id).await?;
        }

        // Update status
        self.update_tx_status(tx, TransactionStatus::failed(err)).await?;

        Ok(())
    }

    /// Fetches the [`FeeContext`].
    async fn get_fee_context(&self) -> Result<FeeContext, SignerError> {
        let fee_history = self
            .provider
            .get_fee_history(
                EIP1559_FEE_ESTIMATION_PAST_BLOCKS,
                Default::default(),
                &[self.fees.priority_fee_percentile],
            )
            .await?;

        let last_base_fee = fee_history.latest_block_base_fee().unwrap_or_default();
        let fee_estimate = self.fees.estimate_eip1559_fees(&fee_history);

        Ok(FeeContext {
            last_base_fee,
            recommended_priority_fee: fee_estimate.max_priority_fee_per_gas,
        })
    }

    #[instrument(skip_all, fields(signer = %self.address(), chain_id = %self.chain_id))]
    async fn validate_transaction(
        &self,
        tx: &mut RelayTransaction,
        fees: Eip1559Estimation,
    ) -> Result<(), SignerError> {
        if let RelayTransactionKind::Intent { quote, .. } = &mut tx.kind {
            // Set payment recipient to us if it hasn't been set
            if quote.intent.payment_recipient().is_zero() {
                quote.intent.set_payment_recipient(self.address());
            }
        }

        let mut request: TransactionRequest = tx.build(0, fees).into();
        // Unset nonce to avoid race condition.
        request.nonce = None;
        request.from = Some(self.address());

        // Try eth_call before committing to send the actual transaction
        // Retry logic needed on Polygon since it sometimes executes eth_call with old state.
        let is_polygon = Chain::from_id(self.chain_id).is_polygon();
        let mut attempt = 0;
        loop {
            let result = self
                .provider
                .call(request.clone())
                .block(BlockId::latest())
                .await
                .map_err(SignerError::from)
                .and_then(|res| {
                    if !tx.is_intent() {
                        return Ok(());
                    }
                    let result = OrchestratorContract::executeCall::abi_decode_returns(&res)?;
                    if result != ORCHESTRATOR_NO_ERROR {
                        return Err(SignerError::IntentRevert { revert_reason: result.into() });
                    }
                    Ok(())
                });

            if result.is_ok() {
                break;
            } else if is_polygon && attempt < 4 {
                attempt += 1;
                self.metrics.simulation_retries.increment(1);
                debug!(error = ?result, ?request, chain_id = self.chain_id, "transaction simulation failed retrying... (attempt {}/5)", attempt);
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            } else {
                error!(?result, ?request, cast_call = %generate_cast_call_command(&request, &Default::default()), "transaction simulation failed");
                result?;
            }
        }

        Ok(())
    }

    /// Signs a given transaction.
    #[instrument(skip_all)]
    async fn sign_transaction(&self, tx: TypedTransaction) -> Result<TxEnvelope, SignerError> {
        Ok(NetworkWallet::<Ethereum>::sign_transaction_from(&self.wallet, self.address(), tx)
            .await?)
    }

    /// Broadcasts a given transaction.
    #[instrument(skip_all, fields(signer = %self.address(), chain_id = %self.chain_id))]
    async fn send_transaction(&self, tx: &TxEnvelope) -> Result<(), SignerError> {
        match self.provider.send_raw_transaction(&tx.encoded_2718()).await {
            Ok(_) => {
                info!(signer = %self.address(), chain_id = %self.chain_id, nonce = %tx.nonce(), tx_hash = %tx.hash(), "Sent transaction");
                Ok(())
            }
            // The node already holds this exact transaction, e.g. from an earlier attempt whose
            // response was lost and retried, so it is sent.
            Err(err) if err.is_already_known() => {
                info!(signer = %self.address(), chain_id = %self.chain_id, nonce = %tx.nonce(), tx_hash = %tx.hash(), "Transaction already known");
                Ok(())
            }
            Err(err) => {
                error!(
                    ?tx,
                    tx_hash = %tx.hash(),
                    nonce = %tx.nonce(),
                    err = %err,
                    "Failed to send transaction"
                );
                Err(err.into())
            }
        }
    }

    /// Sends `tx` with `eth_sendRawTransactionSync` and returns its receipt, or `None` if the node
    /// did not return one within [`Self::watch_window`], in which case the caller watches for it.
    async fn send_transaction_sync(
        &self,
        tx: &TxEnvelope,
    ) -> Result<Option<TransactionReceipt>, SignerError> {
        let request = self.provider.client().request::<_, TransactionReceipt>(
            "eth_sendRawTransactionSync",
            (Bytes::from(tx.encoded_2718()),),
        );
        match tokio::time::timeout(self.watch_window(), request).await {
            Ok(Ok(receipt)) => {
                info!(signer = %self.address(), chain_id = %self.chain_id, nonce = %tx.nonce(), tx_hash = %tx.hash(), "Sent transaction, got receipt");
                Ok(Some(receipt))
            }
            // Pooled but not included in time (EIP-7966 answers with code 4), or already pooled.
            Ok(Err(err))
                if err.is_already_known() || err.as_error_resp().is_some_and(|e| e.code == 4) =>
            {
                info!(signer = %self.address(), chain_id = %self.chain_id, nonce = %tx.nonce(), tx_hash = %tx.hash(), %err, "Sent transaction, no receipt from sync send");
                Ok(None)
            }
            Ok(Err(err)) => {
                error!(
                    ?tx,
                    tx_hash = %tx.hash(),
                    nonce = %tx.nonce(),
                    err = %err,
                    "Failed to send transaction"
                );
                Err(err.into())
            }
            // No answer in time. The transaction may be pooled, so it is watched like a sent one.
            Err(_) => {
                info!(signer = %self.address(), chain_id = %self.chain_id, nonce = %tx.nonce(), tx_hash = %tx.hash(), "Sent transaction, no answer to the sync send in time");
                Ok(None)
            }
        }
    }

    /// How long one watch for a sent transaction lasts before it is resent or replaced.
    fn watch_window(&self) -> Duration {
        (self.block_time * 2).max(self.config.min_watch_window)
    }

    /// Takes the next local nonce.
    async fn next_nonce(&self) -> u64 {
        let mut nonce = self.nonce.lock().await;
        let current_nonce = *nonce;
        *nonce += 1;
        current_nonce
    }

    /// Moves the local nonce up to the node's pending nonce if it is behind. Never moves it down,
    /// since transactions using the nonces in between may still be in flight.
    async fn sync_nonce(&self) {
        if let Ok(nonce) = self.provider.get_transaction_count(self.address()).pending().await {
            self.metrics.nonce.absolute(nonce);
            let mut lock = self.nonce.lock().await;
            if nonce > *lock {
                warn!(%nonce, signer = %self.address(), chain_id = %self.chain_id, "on-chain nonce is ahead of local");
                *lock = nonce;
            }
        }
    }

    /// Waits for a pending transaction to be confirmed.
    ///
    /// Receives a mutable reference to [`SentTransaction`] and might potentially modify it when
    /// bumping the fees.
    #[instrument(skip_all, fields(signer = %self.address(), chain_id = %self.chain_id, tx_hash = %tx.best_tx().tx_hash()))]
    async fn watch_transaction_inner(
        &self,
        tx: &mut PendingTransaction,
    ) -> Result<TransactionReceipt, SignerError> {
        let mut last_sent_at = Instant::now();

        loop {
            if last_sent_at.elapsed() >= self.config.transaction_timeout {
                error!(?tx, "Transaction timed out");
                return Err(SignerError::TxTimeout);
            }

            let mut handles = FuturesUnordered::new();
            for sent in &tx.sent {
                handles.push(self.monitor.watch_transaction(*sent.tx_hash(), self.watch_window()));
            }

            while let Some(receipt_opt) = handles.next().await {
                if let Some(receipt) = receipt_opt {
                    return Ok(receipt);
                }
            }

            let fees = self.get_fee_context().await?;
            let best_tx = tx.best_tx();

            if let Some(new_fees) =
                fees.prepare_replacement(best_tx, tx.tx.max_fee_for_transaction())?
            {
                let new_tx = tx.tx.build(tx.nonce(), new_fees);
                let replacement = self.sign_transaction(new_tx).await?;
                self.storage.add_pending_envelope(tx.id(), &replacement).await?;
                // why: before the send, whose response can be lost after the node took it. The
                // landing check below only looks at what is listed here.
                tx.sent.push(replacement.clone());
                self.send_transaction(&replacement).await?;
                self.metrics.replacements_sent.increment(1);
                self.update_tx_status(tx.id(), TransactionStatus::Pending(*replacement.tx_hash()))
                    .await?;
                last_sent_at = Instant::now();
            } else {
                info!(signer = %self.address(), chain_id = %self.chain_id, nonce = %best_tx.nonce(), tx_hash = %best_tx.tx_hash(), "Resending transaction");
                if let Err(err) = self.provider.send_raw_transaction(&best_tx.encoded_2718()).await
                    // we need to ignore errors:
                    //      if the tx is already known then the tx is still pooled and waiting for inclusion
                    //      if the nonce is too low, then the tx just got mined and we missed the receipt
                    // In these cases we start another iteration of fetching receipts
                    && !(err.is_already_known() || err.is_nonce_too_low())
                {
                    debug!(%err, "failed to resubmit transaction");
                }
            }
        }
    }

    /// Awaits the given [`PendingTransaction`] and watches it for status updates.
    #[instrument(skip_all, fields(tx_id = %tx.tx.id))]
    async fn watch_transaction(&self, mut tx: PendingTransaction) -> Result<(), SignerError> {
        Span::current().add_link(tx.tx.trace_context.span().span_context().clone());

        // todo: set parent span to context in pendingtx
        self.metrics.pending.increment(1);
        match self.watch_transaction_inner(&mut tx).await {
            Ok(receipt) => {
                self.on_confirmed_transaction(tx, receipt).await?;
            }
            Err(err) => {
                error!(%err, "failed to wait for transaction confirmation, closing nonce gap");

                // If we've failed to send the transaction, start closing the nonce gap to make sure
                // we occupy the chosen nonce.
                if !self.close_nonce_gap(tx.nonce(), Some(tx.fees())).await {
                    // why: the nonce is still free, so the signed transaction can still land. A
                    // failure now could report an intent that executes. It stays pending in
                    // storage, is watched again on restart, and the stall check reports it.
                    error!(tx_id = %tx.id(), nonce = tx.nonce(), signer = %self.address(), chain_id = %self.chain_id, "nonce gap left open, keeping the transaction pending");
                    return Ok(());
                }

                // After making sure that the nonce is occupied, check if it was occupied by one of
                // the transactions sent before.
                for sent in &tx.sent {
                    if let Some(receipt) = self.receipt_with_retries(*sent.tx_hash()).await
                        && receipt.block_number.is_some()
                    {
                        self.on_confirmed_transaction(tx, receipt).await?;
                        return Ok(());
                    }
                }

                // None of the sent transactions confirmed, mark transaction as failed.
                self.metrics.pending.decrement(1);
                // why: no hold back. It was broadcast, so it may have landed or still land, and
                // a failed read looks the same as a miss. The hold lapses on its own.
                self.on_failed_transaction(tx.id(), None, err).await?;
            }
        }

        Ok(())
    }

    /// Reads a receipt, retrying a failed read. `None` when the node has none or stays
    /// unreachable.
    async fn receipt_with_retries(&self, tx_hash: B256) -> Option<TransactionReceipt> {
        for attempt in 1..=RECEIPT_READ_ATTEMPTS {
            match self.provider.get_transaction_receipt(tx_hash).await {
                Ok(receipt) => return receipt,
                Err(err) if attempt < RECEIPT_READ_ATTEMPTS => {
                    warn!(%err, %tx_hash, attempt, "failed to read a receipt, retrying");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(err) => warn!(%err, %tx_hash, "failed to read a receipt, giving up"),
            }
        }
        None
    }

    /// Broadcasts a given transaction and waits for it to be confirmed, notifying `status_tx` on
    /// each status update.
    async fn send_and_watch_transaction(
        &self,
        mut tx: RelayTransaction,
    ) -> Result<(), SignerError> {
        self.metrics
            .time_in_queue
            .record(Utc::now().signed_duration_since(tx.received_at).num_milliseconds() as f64);

        // Fetch the fees for the first transaction.
        let fees = match self
            .get_fee_context()
            .await
            .and_then(|fees| Ok(fees.fees_for_new_transaction(tx.max_fee_for_transaction())?))
        {
            Ok(fees) => fees,
            Err(err) => {
                self.on_failed_transaction(tx.id, tx.sponsorship_hold, err).await?;
                return Ok(());
            }
        };

        // Validate the transaction.
        if let Err(err) = self.validate_transaction(&mut tx, fees).await {
            self.on_failed_transaction(tx.id, tx.sponsorship_hold, err).await?;
            return Ok(());
        }

        // Choose nonce for the transaction.
        let mut nonce = self.next_nonce().await;

        let tx_id = tx.id;
        let sponsorship_hold = tx.sponsorship_hold;

        let try_send = async {
            let mut resynced = false;
            loop {
                // sign transaction
                let signed = self.sign_transaction(tx.build(nonce, fees)).await?;

                // write pending transaction to storage first to avoid race condition
                let pending = PendingTransaction {
                    tx: tx.clone(),
                    sent: vec![signed.clone()],
                    signer: self.address(),
                    sent_at: Utc::now(),
                };
                self.storage.replace_queued_tx_with_pending(&pending).await?;

                // send transaction and update status
                let sent = if self.config.send_raw_transaction_sync {
                    self.send_transaction_sync(&signed).await
                } else {
                    self.send_transaction(&signed).await.map(|()| None)
                };
                let receipt = match sent {
                    // Something outside this relay took the nonce, e.g. another relay with the
                    // same keys. The node rejected the transaction, so drop it, catch up with the
                    // node's nonce and send once more instead of failing the intent.
                    Err(SignerError::Rpc(err))
                        if !resynced
                            && (err.is_nonce_too_low() || err.is_replacement_underpriced()) =>
                    {
                        warn!(%err, %nonce, signer = %self.address(), chain_id = %self.chain_id, "nonce already used, resyncing");
                        self.storage.remove_pending_transaction(tx_id).await?;
                        self.sync_nonce().await;
                        nonce = self.next_nonce().await;
                        resynced = true;
                        continue;
                    }
                    // The node never answered (a timeout, a dropped connection, a gateway error),
                    // so the transaction may be in its pool. Failing the intent here could report
                    // a failure for a transaction that lands. Watch it like a sent one instead:
                    // the watcher resends it, and fills the nonce if it never lands.
                    Err(SignerError::Rpc(err)) if err.as_error_resp().is_none() => {
                        warn!(%err, tx_hash = %signed.hash(), signer = %self.address(), chain_id = %self.chain_id, "no answer to the send, watching the transaction");
                        None
                    }
                    result => result?,
                };
                // why: the transaction is out. A status write must not turn it into a failure,
                // that path treats it as never sent.
                if let Err(err) =
                    self.update_tx_status(tx_id, TransactionStatus::Pending(*signed.hash())).await
                {
                    warn!(%err, %tx_id, "failed to store the pending status of a sent transaction");
                }
                return Ok::<_, SignerError>((pending, receipt));
            }
        };

        let result = try_send.await;
        match result {
            Ok((tx, Some(receipt))) => {
                // `on_confirmed_transaction` expects the transaction to be counted as pending.
                self.metrics.pending.increment(1);
                self.on_confirmed_transaction(tx, receipt).await?;
                Ok(())
            }
            Ok((tx, None)) => self.watch_transaction(tx).await,
            Err(err) => {
                error!(%err, tx_id = %tx_id, signer = %self.address(), chain_id = %self.chain_id, "failed to send a transaction");

                self.on_failed_transaction(tx_id, sponsorship_hold, err).await?;

                // If no other transaction occupied the next nonce, we can just reset it.
                {
                    let mut lock = self.nonce.lock().await;
                    if *lock == nonce + 1 {
                        *lock = nonce;
                        return Ok(());
                    }
                }

                // Otherwise, we need to close the nonce gap.
                self.close_nonce_gap(nonce, None).await;

                Ok(())
            }
        }
    }

    /// Closes the nonce gap at `nonce` by occupying it with an empty transaction to the signer
    /// itself. Returns whether the chain moved past `nonce`.
    ///
    /// This can be called in 2 cases:
    ///     1. We failed to send a transaction. This is very unlikely, and if happens, hard to
    ///        recover as it most likely signals critical KMS or RPC failure.
    ///     2. We failed to wait for a transaction to be mined. This is more likely, and means that
    ///        transaction wa successfully broadcasted but never confirmed likely causing a nonce
    ///        gap.
    ///
    /// A missing lower nonce keeps `nonce` from ever landing (ENG-414: a lost nonce 18 held
    /// nonce 19 for 76 minutes), so each round also fills the empty nonces below it, see
    /// [`Self::send_gap_fillers`]. The filler at `nonce` outbids only what the node refused it
    /// over, up to a ceiling over the estimate. The rounds are capped: past them the gap stays
    /// open, the caller keeps its transaction pending, and the stall check reports the signer.
    #[instrument(skip_all, fields(signer = %self.address(), chain_id = %self.chain_id, %nonce))]
    async fn close_nonce_gap(&self, nonce: u64, min_fees: Option<Eip1559Estimation>) -> bool {
        self.metrics.detected_nonce_gaps.increment(1);
        warn!(signer = %self.address(), chain_id = %self.chain_id, %nonce, "closing nonce gap");

        // What sits at `nonce` as far as this closer knows: at first the transaction the gap
        // belongs to, which may still be pooled.
        let mut target = min_fees.map(TargetFiller::Outbid);

        for attempt in 1..=GAP_CLOSE_ROUNDS {
            match self.provider.get_transaction_count(self.address()).await {
                Ok(chain_nonce) if chain_nonce > nonce => {
                    info!(signer = %self.address(), chain_id = %self.chain_id, %nonce, %chain_nonce, "nonce gap closed");
                    self.metrics.closed_nonce_gaps.increment(1);
                    return true;
                }
                Ok(chain_nonce) => self.send_gap_fillers(chain_nonce, nonce, &mut target).await,
                Err(err) => {
                    self.metrics.nonce_gap_errors.increment(1);
                    error!(signer = %self.address(), chain_id = %self.chain_id, %nonce, %err, attempt, "failed to read the chain nonce while closing a gap");
                }
            }

            if self.wait_for_chain_nonce_past(nonce).await {
                info!(signer = %self.address(), chain_id = %self.chain_id, %nonce, attempt, "nonce gap closed");
                self.metrics.closed_nonce_gaps.increment(1);
                return true;
            }

            self.metrics.nonce_gap_errors.increment(1);
            error!(signer = %self.address(), chain_id = %self.chain_id, %nonce, attempt, "nonce gap still open");
        }

        self.metrics.unclosed_nonce_gaps.increment(1);
        error!(signer = %self.address(), chain_id = %self.chain_id, %nonce, rounds = GAP_CLOSE_ROUNDS, "gave up closing a nonce gap, the signer stays stuck until it is filled");
        false
    }

    /// One round of fillers: the empty nonces below `nonce`, then `nonce` itself. A failure at
    /// one nonce is logged and the rest still go out, the target always.
    async fn send_gap_fillers(
        &self,
        chain_nonce: u64,
        nonce: u64,
        target: &mut Option<TargetFiller>,
    ) {
        let estimate = match self.estimate_eip1559_fees().await {
            Ok(estimate) => estimate,
            Err(err) => {
                self.metrics.nonce_gap_errors.increment(1);
                error!(signer = %self.address(), chain_id = %self.chain_id, %nonce, %err, "failed to estimate fees while closing a gap");
                return;
            }
        };
        // Estimated, not 21000: Arbitrum chains charge the L1 data fee as extra gas,
        // so a plain transfer there needs more than the intrinsic 21000.
        let gas_limit = match self
            .provider
            .estimate_gas(TransactionRequest::default().from(self.address()).to(self.address()))
            .await
        {
            Ok(gas_limit) => gas_limit,
            Err(err) => {
                self.metrics.nonce_gap_errors.increment(1);
                error!(signer = %self.address(), chain_id = %self.chain_id, %nonce, %err, "failed to estimate gas while closing a gap");
                return;
            }
        };

        for lower in self.empty_lower_nonces(chain_nonce, nonce).await {
            // why: the plain estimate and never a bump, so a filler only takes a nonce nothing
            // holds. One the node refuses is left to whatever holds it.
            if let Err(err) = self.send_gap_filler(lower, estimate, gas_limit).await {
                self.metrics.nonce_gap_errors.increment(1);
                error!(signer = %self.address(), chain_id = %self.chain_id, nonce = lower, %err, "failed to send a lower nonce gap filler");
            }
        }

        let fees = target_filler_fees(estimate, *target);
        match self.send_gap_filler(nonce, fees, gas_limit).await {
            Ok(true) => *target = Some(TargetFiller::Pooled(fees)),
            // Refused over something priced higher: outbid it next round.
            Ok(false) => *target = Some(TargetFiller::Outbid(fees)),
            Err(err) => {
                self.metrics.nonce_gap_errors.increment(1);
                error!(signer = %self.address(), chain_id = %self.chain_id, %nonce, %err, "failed to send the nonce gap filler");
            }
        }
    }

    /// Nonces below `nonce` that nothing holds, so a filler can only take an empty slot.
    ///
    /// The node's pending nonce counts every nonce pooled without a gap from the chain's, so only
    /// nonces from it up are empty (ENG-414: latest 18, pending 18, 19 queued). Of those, the
    /// ones this relay stored as pending are left to their watchers, which resend them. When
    /// either read fails no lower nonce is filled that round.
    async fn empty_lower_nonces(&self, chain_nonce: u64, nonce: u64) -> Vec<u64> {
        let pending_nonce = match self
            .provider
            .get_transaction_count(self.address())
            .pending()
            .await
        {
            Ok(pending_nonce) => pending_nonce,
            Err(err) => {
                warn!(signer = %self.address(), chain_id = %self.chain_id, %err, "failed to read the pending nonce while closing a gap");
                return Vec::new();
            }
        };
        let own: BTreeSet<u64> = match self
            .storage
            .read_pending_transactions(self.address(), self.chain_id)
            .await
        {
            Ok(pending) => pending.iter().map(|tx| tx.nonce()).collect(),
            Err(err) => {
                warn!(signer = %self.address(), chain_id = %self.chain_id, %err, "failed to read pending transactions while closing a gap");
                return Vec::new();
            }
        };

        (chain_nonce.max(pending_nonce)..nonce)
            .filter(|n| !own.contains(n))
            .take(MAX_GAP_FILLERS)
            .collect()
    }

    /// Signs and sends one empty transaction at `nonce`. `false` when the node refused it because
    /// the nonce is already taken, in the pool or on chain.
    async fn send_gap_filler(
        &self,
        nonce: u64,
        fees: Eip1559Estimation,
        gas_limit: u64,
    ) -> Result<bool, SignerError> {
        let tx = TypedTransaction::Eip1559(TxEip1559 {
            chain_id: self.chain_id,
            nonce,
            to: self.address().into(),
            gas_limit,
            max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
            max_fee_per_gas: fees.max_fee_per_gas,
            ..Default::default()
        });
        let tx = self.sign_transaction(tx).await?;
        let tx_hash = *tx.tx_hash();

        match self.provider.send_raw_transaction(&tx.encoded_2718()).await {
            Ok(_) => {
                info!(signer = %self.address(), chain_id = %self.chain_id, %nonce, %tx_hash, max_fee_per_gas = fees.max_fee_per_gas, "sent nonce gap filler");
                Ok(true)
            }
            Err(err) if err.is_already_known() => {
                info!(signer = %self.address(), chain_id = %self.chain_id, %nonce, %tx_hash, "nonce gap filler already pooled");
                Ok(true)
            }
            Err(err) if err.is_replacement_underpriced() || err.is_nonce_too_low() => {
                info!(signer = %self.address(), chain_id = %self.chain_id, %nonce, %tx_hash, %err, "nonce already taken, no filler needed");
                Ok(false)
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Polls the chain nonce for about 10 blocks. `true` once it has moved past `nonce`.
    async fn wait_for_chain_nonce_past(&self, nonce: u64) -> bool {
        let poll = self.block_time.max(Duration::from_millis(500));
        let deadline = Instant::now() + (self.block_time * 10).max(Duration::from_secs(5));
        while Instant::now() < deadline {
            tokio::time::sleep(poll).await;
            if let Ok(chain_nonce) = self.provider.get_transaction_count(self.address()).await
                && chain_nonce > nonce
            {
                return true;
            }
        }
        false
    }

    /// Reports the signer as stalled while its chain nonce has not moved for
    /// [`TransactionServiceConfig::signer_stall_threshold`] with transactions in flight, through
    /// the `signer.stalled` gauge and the relay's `health`.
    async fn watch_for_stall(&self) {
        let threshold = self.config.signer_stall_threshold;
        let interval = (threshold / 6).clamp(Duration::from_millis(200), Duration::from_secs(30));
        let mut tracker = StallTracker::default();
        let mut last_seen = None;

        loop {
            tokio::time::sleep(interval).await;
            let chain_nonce = match settled_nonce(last_seen, *self.nonce.lock().await) {
                Some(nonce) => nonce,
                None => match self.provider.get_transaction_count(self.address()).await {
                    Ok(nonce) => nonce,
                    Err(err) => {
                        debug!(signer = %self.address(), chain_id = %self.chain_id, %err, "failed to read the nonce for the stall check");
                        continue;
                    }
                },
            };
            last_seen = Some(chain_nonce);
            let local_nonce = *self.nonce.lock().await;
            let stuck_for = tracker.observe(chain_nonce, local_nonce > chain_nonce, Instant::now());
            let stalled = stuck_for >= threshold;

            if stalled {
                error!(signer = %self.address(), chain_id = %self.chain_id, %chain_nonce, %local_nonce, stuck_secs = stuck_for.as_secs(), "signer stalled: its nonce has not moved with transactions in flight");
            }
            if self.stalled_signers.set(self.address(), stalled) && !stalled {
                info!(signer = %self.address(), chain_id = %self.chain_id, %chain_nonce, "signer moving again");
            }
            self.metrics.stalled.set(if stalled { 1.0 } else { 0.0 });
        }
    }

    /// Fetches the current signer balance and checks if the signer should be paused/unpaused.
    async fn record_and_check_balance(&self) -> Result<(), SignerError> {
        let (balance, fees) = try_join!(
            self.provider.get_balance(self.address()).into_future(),
            self.estimate_eip1559_fees()
        )?;

        let min_balance = self.fees.minimum_signer_balance(fees.max_fee_per_gas);

        if !self.is_paused() {
            if balance < min_balance {
                warn!(
                    address=?self.address(),
                    chain_id = %self.chain_id,
                    ?balance,
                    max_fee_per_gas = ?fees.max_fee_per_gas,
                    ?min_balance,
                    "signer balance is too low, pausing"
                );
                self.emit_event(SignerEvent::PauseSigner(self.id()));
                self.paused.store(true, Ordering::Relaxed);

                let context_res = self.create_pull_gas_context(&fees).await.inspect_err(|err| {
                    error!(
                        signer = %self.address(),
                        chain_id = %self.chain_id,
                        funder = %self.funder,
                        ?err,
                        "Failed to create pull gas context"
                    );
                })?;

                let Some(context) = context_res else {
                    // if we get nothing, it means we can't pay for the pull gas tx, and need to
                    // keep the signer paused. This means it will need to be funded
                    return Ok(());
                };

                // try to pull gas after pausing
                self.initiate_pull_gas(&fees, context).await.inspect_err(|err| {
                    error!(
                        signer = %self.address(),
                        chain_id = %self.chain_id,
                        funder = %self.funder,
                        ?err,
                        "Failed to pull gas"
                    );
                })?;

                self.paused.store(false, Ordering::Relaxed);
            }
        } else if balance >= min_balance {
            debug!(signer = %self.address(), chain_id = %self.chain_id, "signer balance is sufficient, re-activating");
            self.emit_event(SignerEvent::ReActive(self.id()));
            self.paused.store(false, Ordering::Relaxed);
        }

        Ok(())
    }

    /// Books what a landed transaction cost against the sponsorship ledger, feeding the
    /// per-subject quota and the global circuit breaker.
    ///
    /// The relay paid for the transaction whatever it did on chain, so the outcome plays no part
    /// here. The quota subject was bound to the quote at prepare per the chain's policy
    /// (address or verified user); fall back to the address for legacy txs with no stored subject.
    async fn book_sponsored_spend(
        &self,
        tx: &RelayTransaction,
        receipt: &TransactionReceipt,
    ) -> Result<(), StorageError> {
        let Some(eoa) = tx.sponsored_account() else {
            return Ok(());
        };

        let gas_used = U256::from(receipt.gas_used);
        let gas_price = U256::from(receipt.effective_gas_price);
        self.storage
            .record_sponsorship_usage(SponsorshipUsage {
                user_address: eoa,
                quota_subject: tx
                    .quota_subject
                    .as_ref()
                    .map_or_else(|| eoa.to_string(), |subject| subject.as_str().to_owned()),
                chain_id: self.chain_id,
                tx_hash: receipt.transaction_hash.to_string(),
                gas_used,
                gas_price,
                eth_spent: gas_used * gas_price,
            })
            .await?;

        // why: after the booking, so the spend is never missing from both. Counting it twice
        // until this runs only errs towards refusing.
        match tx.sponsorship_hold {
            Some(digest) => self.storage.release_sponsorship(digest, self.chain_id).await,
            None => Ok(()),
        }
    }

    /// Fetches receipt of a confirmed transaction and records metrics.
    async fn record_confirmed_metrics(&self, tx: PendingTransaction, receipt: TransactionReceipt) {
        if !tx.tx.is_intent() {
            return;
        }

        let tx_hash = receipt.transaction_hash;

        self.metrics.gas_spent.increment(receipt.gas_used as f64);
        self.metrics.native_spent.increment(f64::from(
            U256::from(receipt.gas_used) * U256::from(receipt.effective_gas_price),
        ));

        if !receipt.status() {
            warn!(%tx_hash, signer = %self.address(), chain_id = %self.chain_id, "transaction reverted");
            self.metrics.failed_intents.increment(1);
            return;
        }

        let Some(event) = IntentExecuted::try_from_receipt(&receipt) else {
            warn!(%tx_hash, signer = %self.address(), chain_id = %self.chain_id, "failed to find IntentExecuted event in receipt");
            self.metrics.failed_intents.increment(1);
            return;
        };

        if event.err != ORCHESTRATOR_NO_ERROR {
            warn!(%tx_hash, err = %event.err, signer = %self.address(), chain_id = %self.chain_id, "intent failed on-chain");
            self.metrics.failed_intents.increment(1);
            return;
        }

        // The inclusion time comes from the receipt's logs when the node sets `blockTimestamp`, so
        // this metric costs one block fetch at most.
        let included_at = match receipt.inner.logs().iter().find_map(|log| log.block_timestamp) {
            Some(timestamp) => Some(timestamp),
            None => match receipt.block_number {
                Some(number) => self
                    .provider
                    .get_block(number.into())
                    .await
                    .ok()
                    .flatten()
                    .map(|block| block.header.timestamp),
                None => None,
            },
        };
        if let Some(included_at) = included_at
            && let Some(blocks) =
                blocks_until_inclusion(tx.sent_at.timestamp() as u64, included_at, self.block_time)
        {
            self.metrics.blocks_until_inclusion.record(blocks as f64);
        }

        self.metrics.successful_intents.increment(1);
    }

    /// Spawns a new [`Signer`] instance. Returns [`SignerTask`] and the pending transactions that
    /// were loaded on startup.
    pub async fn into_future(self) -> eyre::Result<(SignerTask, Vec<PendingTransaction>)> {
        let loaded_transactions = self
            .storage
            .read_pending_transactions(self.address(), self.chain_id)
            .await
            .wrap_err("failed to read pending transactions")?;

        // Make sure that loaded transactions are not getting overridden by the new ones
        {
            let mut lock = self.nonce.lock().await;
            if let Some(nonce) = loaded_transactions.iter().map(|tx| tx.nonce() + 1).max()
                && nonce > *lock
            {
                *lock = nonce;
            }
        }

        // wait for any pending pull gas transaction (should only be one at most)
        let _ = try_join_all(
            self.storage
                .load_pending_pull_gas_transactions(self.address(), self.chain_id)
                .await
                .wrap_err("failed to load pending pull gas transactions")?
                .into_iter()
                .map(|tx| self.resume_pull_gas_transaction(tx)),
        )
        .await;

        let latest_nonce = self.provider.get_transaction_count(self.address()).await?;
        let gapped_nonces = (latest_nonce..*self.nonce.lock().await)
            .filter(|nonce| {
                if !loaded_transactions.iter().any(|tx| tx.nonce() == *nonce) {
                    warn!(%nonce, signer = %self.address(), chain_id = %self.chain_id, "nonce gap on startup");
                    true
                } else {
                    false
                }
            })
            .collect::<Vec<_>>();

        if let Err(err) = self.record_and_check_balance().await {
            warn!(%err, signer = %self.address(), chain_id = %self.chain_id, "signer balance check failed on startup");
        }

        if self.is_paused() && (!gapped_nonces.is_empty() || !loaded_transactions.is_empty()) {
            warn!(signer = %self.address(), chain_id = %self.chain_id, "signer is paused, but there are pending transactions loaded on startup");
        }

        let mut pending = JoinSet::new();
        let mut maintenance = JoinSet::new();

        for nonce in latest_nonce..*self.nonce.lock().await {
            if !loaded_transactions.iter().any(|tx| tx.nonce() == nonce) {
                warn!(%nonce, "nonce gap on startup");
                let this = self.clone();
                pending.spawn(async move {
                    this.close_nonce_gap(nonce, None).await;
                    Ok(())
                });
            }
        }

        // Watch pending transactions that were loaded from storage
        for tx in loaded_transactions.iter().cloned() {
            let signer = self.clone();
            pending.spawn(async move { signer.watch_transaction(tx).await });
        }

        // Create a never ending task that checks if on-chain nonce has diverged from local
        // nonce
        let this = self.clone();
        maintenance.spawn(async move {
            loop {
                tokio::time::sleep(this.config.nonce_check_interval).await;
                this.sync_nonce().await;
            }
        });

        // A never ending task that reports the signer while its nonce stops moving.
        let this = self.clone();
        maintenance.spawn(async move { this.watch_for_stall().await });

        // create a never ending task that checks signer balance.
        let this = self.clone();
        maintenance.spawn(async move {
            loop {
                tokio::time::sleep(this.config.balance_check_interval).await;

                if let Err(err) = this.record_and_check_balance().await {
                    warn!(%err, signer = %this.address(), chain_id = %this.chain_id, "failed to check signer balance");
                }
            }
        });

        Ok((
            SignerTask { signer: self, pending, _maintenance: maintenance, waker: None },
            loaded_transactions,
        ))
    }

    /// Fetches the information required to create a pull gas transaction. If the account does not
    /// have enough balance to broadcast the transaction, this will return None.
    pub async fn create_pull_gas_context(
        &self,
        fees: &Eip1559Estimation,
    ) -> Result<Option<PullGasContext>, SignerError> {
        let funding_amount = self.fees.top_up_amount(fees.max_fee_per_gas);

        info!(
            amount = %funding_amount,
            signer = %self.address(),
            chain_id = %self.chain_id,
            funder = %self.funder,
            "pulling gas from SimpleFunder"
        );

        let call = IFunder::pullGasCall { amount: funding_amount }.abi_encode();
        let tx = TransactionRequest::default()
            .to(self.funder)
            .input(call.clone().into())
            .from(self.address());

        let (balance, block_number, gas_limit) = try_join!(
            async { self.provider.get_balance(self.funder).await },
            async { self.provider.get_block_number().await },
            async { self.provider.estimate_gas(tx).await }
        )?;

        // determine if the pull gas transaction would fail, by checking balance against the tx
        // cost.
        let tx_cost = fees.max_fee_per_gas * gas_limit as u128;
        if balance < tx_cost {
            warn!(
                signer = %self.address(),
                amount = %funding_amount,
                chain_id = %self.chain_id,
                %balance,
                %tx_cost,
                "Cannot call pullGas, signer balance is too low to pay for pullGas transaction"
            );
            return Ok(None);
        }

        Ok(Some(PullGasContext { balance, block_number, gas_limit, funding_amount, call }))
    }

    /// Initiates a pull gas transaction to top up the signer's balance using the funder. It will
    /// lock liquidity before broadcasting the transaction.
    pub async fn initiate_pull_gas(
        &self,
        fees: &Eip1559Estimation,
        pull_gas_context: PullGasContext,
    ) -> Result<(), SignerError> {
        let PullGasContext { balance, block_number, gas_limit, funding_amount, call } =
            pull_gas_context;

        let lock_input = LockLiquidityInput {
            current_balance: balance,
            block_number,
            lock_amount: funding_amount,
        };

        let nonce = self.next_nonce().await;

        let tx = TxEip1559 {
            chain_id: self.chain_id,
            nonce,
            to: self.funder.into(),
            input: call.into(),
            value: U256::ZERO,
            max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
            max_fee_per_gas: fees.max_fee_per_gas,
            gas_limit,
            ..Default::default()
        };

        let signed_tx = self.sign_transaction(TypedTransaction::Eip1559(tx)).await?;
        self.storage.lock_liquidity_for_pull_gas(&signed_tx, self.address(), lock_input).await?;

        let result = self.broadcast_and_monitor_pull_gas(&signed_tx).await;
        self.update_pull_gas_state_and_unlock_liquidity(
            &signed_tx,
            funding_amount,
            result.as_ref().ok(),
        )
        .await?;

        result.map(|_| ())
    }

    /// Resumes a pending pull gas transaction by checking its on-chain status.
    ///
    /// This is used during startup to handle transactions that were interrupted
    /// by a crash or restart. It either:
    /// - Updates state if the transaction was already mined
    /// - Resends the transaction if it wasn't broadcast
    async fn resume_pull_gas_transaction(&self, tx: TxEnvelope) -> Result<(), SignerError> {
        let tx_hash = *tx.tx_hash();
        let amount = IFunder::pullGasCall::abi_decode(tx.input())
            .map(|call| call.amount)
            .unwrap_or_default();

        let receipt = match self.provider.get_transaction_receipt(tx_hash).await? {
            Some(receipt) => Some(receipt),
            None => {
                if self.provider.get_transaction_by_hash(tx_hash).await?.is_some() {
                    info!(?tx_hash, signer = %self.address(), chain_id = %self.chain_id, "pull gas transaction found in pool, waiting for confirmation");
                    self.wait_for_receipt(tx_hash).await
                } else {
                    info!(?tx_hash, signer = %self.address(), chain_id = %self.chain_id, "pull gas transaction not found, attempting to send");
                    self.broadcast_and_monitor_pull_gas(&tx).await.ok()
                }
            }
        };

        self.update_pull_gas_state_and_unlock_liquidity(&tx, amount, receipt.as_ref()).await
    }

    /// Broadcasts a pull gas transaction and monitors it until confirmed.
    ///
    /// This handles the actual transaction broadcast and monitoring,
    /// updating the nonce on success.
    async fn broadcast_and_monitor_pull_gas(
        &self,
        signed_tx: &TxEnvelope,
    ) -> Result<TransactionReceipt, SignerError> {
        self.send_transaction(signed_tx).await?;

        let receipt =
            self.wait_for_receipt(*signed_tx.tx_hash()).await.ok_or(SignerError::TxTimeout)?;

        if receipt.status() {
            Ok(receipt)
        } else {
            Err(SignerError::Other("pullGas reverted".into()))
        }
    }

    /// Waits for `tx_hash` to be mined, for as long as an intent transaction would be given
    /// ([`TransactionServiceConfig::transaction_timeout`]).
    ///
    /// A single watch only covers two block times, so this keeps watching, and asks the node for
    /// the receipt once more at the end in case the watcher missed the inclusion.
    async fn wait_for_receipt(&self, tx_hash: B256) -> Option<TransactionReceipt> {
        let started = Instant::now();
        // A zero block time (instant mining) would make each watch return at once.
        let watch = self.watch_window().max(Duration::from_secs(1));
        while started.elapsed() < self.config.transaction_timeout {
            if let Some(receipt) = self.monitor.watch_transaction(tx_hash, watch).await {
                return Some(receipt);
            }
        }
        self.provider
            .get_transaction_receipt(tx_hash)
            .await
            .ok()
            .flatten()
            .filter(|receipt| receipt.block_number.is_some())
    }

    /// Updates the pull gas transaction state in storage and unlocks liquidity.
    ///
    /// This is the final step in any pull gas transaction flow, ensuring
    /// that the storage state is consistent and liquidity is properly unlocked.
    async fn update_pull_gas_state_and_unlock_liquidity(
        &self,
        signed_tx: &TxEnvelope,
        amount: U256,
        receipt: Option<&TransactionReceipt>,
    ) -> Result<(), SignerError> {
        let (state, block_number) = match receipt {
            Some(r) if r.status() => (PullGasState::Completed, r.block_number.unwrap_or_default()),
            Some(r) => (PullGasState::Failed, r.block_number.unwrap_or_default()),
            None => {
                (PullGasState::Failed, self.provider.get_block_number().await.unwrap_or_default())
            }
        };

        self.storage
            .update_pull_gas_and_unlock_liquidity(
                *signed_tx.tx_hash(),
                self.chain_id,
                amount,
                state,
                block_number,
            )
            .await?;

        info!(
            tx_hash = %signed_tx.tx_hash(),
            signer = %self.address(),
            chain_id = %self.chain_id,
            state = %state,
            amount = %amount,
            "pull gas transaction finalized"
        );

        Ok(())
    }
}

/// The information required to build a pull gas transaction.
#[derive(Debug)]
pub struct PullGasContext {
    /// The balance of the funder account
    balance: U256,
    /// The block number
    block_number: u64,
    /// The gas limit
    gas_limit: u64,
    /// The funding amount
    funding_amount: U256,
    /// The input for the pull gas transaction
    call: Vec<u8>,
}

/// A unique identifier for one [`Signer`]
#[derive(Debug, Clone, Eq, PartialEq, Copy, Hash)]
pub struct SignerId(u64);

impl SignerId {
    /// Creates a new identifier.
    pub const fn new(id: u64) -> Self {
        Self(id)
    }
}

impl Display for SignerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Signer({})", self.0)
    }
}

/// A never ending future operating on [`Signer`] and handling transactions sending.
#[derive(derive_more::Debug)]
pub struct SignerTask {
    /// The signer instance.
    signer: Signer,
    /// All currently pending tasks. Those include pending transactions and nonce gap closing
    /// tasks.
    pending: JoinSet<Result<(), SignerError>>,
    /// All running maintenance tasks. Those are never ending futures that are performing various
    /// checks and potentially modify the signer state.
    ///
    /// Right now those include nonce gaps detection and balance checks.
    ///
    /// We don't poll this [`JoinSet`] as it will never yield anything and simply keep it to make
    /// sure the tasks are aborted once [`SignerTask`] is dropped.
    _maintenance: JoinSet<()>,
    /// Waker used to wake the signer task when new transactions are pushed.
    waker: Option<Waker>,
}

impl SignerTask {
    /// Pushes a new traаnsaction to the signer.
    ///
    /// Note; the transaction sending future is not polled until the [`SignerTask`] is polled.
    pub fn push_transaction(&mut self, tx: RelayTransaction) {
        let signer = self.signer.clone();
        self.pending.spawn(async move {
            let span = span!(
                Level::INFO,
                "process tx",
                otel.kind = ?SpanKind::Consumer,
                messaging.system = "pg",
                messaging.destination.name = "tx",
                messaging.operation.name = "consume",
                messaging.operation.type = "process",
                messaging.message.id = %tx.id,
            );
            span.add_link(tx.trace_context.span().span_context().clone());

            signer.send_and_watch_transaction(tx).instrument(span).await
        });
        if let Some(waker) = &self.waker {
            waker.wake_by_ref();
        }
    }

    /// Returns the number of pending transactions currently being processed by the signer.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Returns the current capacity of the signer.
    pub fn capacity(&self) -> usize {
        if self.is_paused() {
            0
        } else {
            self.signer.config.max_transactions_per_signer.saturating_sub(self.pending.len())
        }
    }

    /// Returns `true` if the signer is paused.
    pub fn is_paused(&self) -> bool {
        self.signer.is_paused()
    }
}

impl Future for SignerTask {
    type Output = ();

    #[instrument(name = "signer", skip_all, fields(address = ?self.signer.address(), chain_id = self.signer.chain_id()))]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let instant = Instant::now();

        let SignerTask { signer, pending, _maintenance: _, waker } = self.get_mut();

        *waker = Some(cx.waker().clone());

        while let Poll::Ready(Some(result)) = pending.poll_join_next(cx) {
            if !matches!(result, Ok(Ok(_))) {
                error!("signer task failed: {:?}", result);
            }
        }

        signer.metrics.poll_duration.record(instant.elapsed().as_nanos() as f64);

        Poll::Pending
    }
}

/// Signers whose nonce has stopped moving with work in flight, read by the relay's `health`.
#[derive(Debug, Clone, Default)]
pub struct StalledSigners(Arc<std::sync::Mutex<BTreeSet<Address>>>);

impl StalledSigners {
    /// Marks `signer` as stalled or not. Returns whether that changed anything.
    pub fn set(&self, signer: Address, stalled: bool) -> bool {
        let mut set = self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if stalled { set.insert(signer) } else { set.remove(&signer) }
    }

    /// The signers stalled right now.
    pub fn list(&self) -> Vec<Address> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).iter().copied().collect()
    }
}

/// How long a signer's chain nonce has stayed put while it had transactions in flight.
#[derive(Debug, Default)]
struct StallTracker {
    /// The chain nonce last seen, and since when it has been stuck there with work in flight.
    stuck: Option<(u64, Instant)>,
}

impl StallTracker {
    /// Records one reading and returns how long the signer has been stuck. An idle signer, or one
    /// whose nonce moved, starts over at zero.
    fn observe(&mut self, chain_nonce: u64, in_flight: bool, now: Instant) -> Duration {
        match self.stuck {
            Some((nonce, since)) if in_flight && nonce == chain_nonce => now - since,
            _ => {
                self.stuck = in_flight.then_some((chain_nonce, now));
                Duration::ZERO
            }
        }
    }
}

/// The chain nonce when it is known without a read: a chain nonce never goes back, so one already
/// at the local nonce means nothing is in flight. Each read is a paid call per signer and chain,
/// and signers are idle most of the day.
fn settled_nonce(last_seen: Option<u64>, local_nonce: u64) -> Option<u64> {
    last_seen.filter(|seen| *seen >= local_nonce)
}

/// Rounds of filling a nonce gap before giving up, each about 10 blocks long.
const GAP_CLOSE_ROUNDS: u32 = 10;

/// Most lower nonces filled in one round. A signer holds at most
/// `max_transactions_per_signer` in flight, so a wider gap means a stale node answer.
const MAX_GAP_FILLERS: usize = 64;

/// A filler's fee never goes above this multiple of the current estimate, so a long series of
/// bumps cannot run away. Past it the filler goes out at the plain estimate, which fills an empty
/// nonce and is refused where something is already pooled.
const GAP_FEE_CEILING: u128 = 4;

/// What a gap closer knows sits at the nonce it closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetFiller {
    /// Something the node holds over these fees: the gap's own transaction, or a filler refused
    /// as underpriced at them.
    Outbid(Eip1559Estimation),
    /// This closer's own filler, accepted at these fees.
    Pooled(Eip1559Estimation),
}

/// Fees for the filler at the nonce being closed. Its own pooled filler is resent as it is while
/// the market has not passed it, so concurrent rounds do not ratchet it up.
fn target_filler_fees(
    estimate: Eip1559Estimation,
    target: Option<TargetFiller>,
) -> Eip1559Estimation {
    match target {
        None => estimate,
        Some(TargetFiller::Pooled(ours)) if ours.max_fee_per_gas >= estimate.max_fee_per_gas => {
            ours
        }
        Some(TargetFiller::Pooled(held) | TargetFiller::Outbid(held)) => {
            gap_filler_fees(estimate, Some(held))
        }
    }
}

/// Fees for a gap filler: the current estimate, or a replacement bump over what was last sent at
/// that nonce when that is higher and under [`GAP_FEE_CEILING`] times the estimate.
fn gap_filler_fees(
    estimate: Eip1559Estimation,
    last_sent: Option<Eip1559Estimation>,
) -> Eip1559Estimation {
    let Some(last) = last_sent else { return estimate };
    let bump = |fee: u128| fee * (100 + MIN_GAS_PRICE_BUMP) / 100;

    let max_fee_per_gas = bump(last.max_fee_per_gas).max(estimate.max_fee_per_gas);
    if max_fee_per_gas > estimate.max_fee_per_gas.saturating_mul(GAP_FEE_CEILING) {
        return estimate;
    }
    let max_priority_fee_per_gas = bump(last.max_priority_fee_per_gas)
        .max(estimate.max_priority_fee_per_gas)
        .min(max_fee_per_gas);

    Eip1559Estimation { max_fee_per_gas, max_priority_fee_per_gas }
}

/// Value recorded in `blocks_until_inclusion` for a transaction sent at `submitted_at` and
/// included in a block stamped `included_at` (unix seconds), estimated from the block time.
fn blocks_until_inclusion(
    submitted_at: u64,
    included_at: u64,
    block_time: Duration,
) -> Option<u64> {
    let block_time = block_time.as_millis();
    if block_time == 0 {
        return None;
    }
    // Position of the inclusion block counted from the first block mined after submission (1 =
    // that block). Recording `position - 2` matches what the block walk this replaced recorded, so
    // the histogram stays comparable.
    let position = (included_at.saturating_sub(submitted_at) as u128 * 1000).div_ceil(block_time);
    Some(position.saturating_sub(2) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_until_inclusion_matches_block_walk() {
        let two_secs = Duration::from_secs(2);
        // Sent at 10 or 11; blocks at 12, 14, 16.
        assert_eq!(blocks_until_inclusion(10, 12, two_secs), Some(0));
        assert_eq!(blocks_until_inclusion(11, 12, two_secs), Some(0));
        assert_eq!(blocks_until_inclusion(10, 14, two_secs), Some(0));
        assert_eq!(blocks_until_inclusion(10, 16, two_secs), Some(1));
        assert_eq!(blocks_until_inclusion(10, 12, Duration::ZERO), None);
    }

    const fn fees(max_fee_per_gas: u128, max_priority_fee_per_gas: u128) -> Eip1559Estimation {
        Eip1559Estimation { max_fee_per_gas, max_priority_fee_per_gas }
    }

    #[test]
    fn a_resent_gap_filler_outbids_its_own_last_attempt() {
        // ENG-414: the retry took a fresh estimate below its own pooled attempt and was refused
        // as underpriced on every round.
        let estimate = fees(11_000_000, 1_000_000);
        let last = fees(11_005_492, 1_000_000);

        let next = gap_filler_fees(estimate, Some(last));
        assert!(next.max_fee_per_gas >= last.max_fee_per_gas * 110 / 100);
        assert!(next.max_priority_fee_per_gas >= last.max_priority_fee_per_gas * 110 / 100);

        // Each round bumps over the one before.
        let after = gap_filler_fees(estimate, Some(next));
        assert!(after.max_fee_per_gas > next.max_fee_per_gas);
    }

    #[test]
    fn a_gap_filler_follows_a_higher_estimate() {
        let estimate = fees(30_000_000, 2_000_000);
        assert_eq!(gap_filler_fees(estimate, None), estimate);
        assert_eq!(gap_filler_fees(estimate, Some(fees(10_000_000, 1_000_000))), estimate);
    }

    #[test]
    fn gap_filler_bumps_stop_at_the_ceiling() {
        let estimate = fees(10_000_000, 1_000_000);
        let mut last = None;
        for _ in 0..GAP_CLOSE_ROUNDS * 3 {
            let next = gap_filler_fees(estimate, last);
            assert!(next.max_fee_per_gas <= estimate.max_fee_per_gas * GAP_FEE_CEILING);
            assert!(next.max_priority_fee_per_gas <= next.max_fee_per_gas);
            last = Some(next);
        }
        // Past the ceiling the plain estimate goes out, which only fills an empty nonce.
        assert_eq!(gap_filler_fees(estimate, Some(fees(39_000_000, 1_000_000))), estimate);
    }

    #[test]
    fn the_target_filler_is_resent_as_is_until_the_market_passes_it() {
        let estimate = fees(10_000_000, 1_000_000);
        let ours = fees(12_000_000, 1_200_000);

        // Accepted and still above the estimate: no ratchet between rounds.
        assert_eq!(target_filler_fees(estimate, Some(TargetFiller::Pooled(ours))), ours);

        // The estimate moved past it: a replacement bump.
        let higher = fees(15_000_000, 1_000_000);
        let next = target_filler_fees(higher, Some(TargetFiller::Pooled(ours)));
        assert!(next.max_fee_per_gas >= ours.max_fee_per_gas * 110 / 100);
        assert!(next.max_fee_per_gas >= higher.max_fee_per_gas);

        // Refused over something pooled: outbid what was tried.
        let outbid = target_filler_fees(estimate, Some(TargetFiller::Outbid(ours)));
        assert!(outbid.max_fee_per_gas >= ours.max_fee_per_gas * 110 / 100);

        // Nothing known there: the estimate.
        assert_eq!(target_filler_fees(estimate, None), estimate);
    }

    #[test]
    fn a_signer_stalls_only_with_work_in_flight_and_a_still_nonce() {
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut tracker = StallTracker::default();

        assert_eq!(tracker.observe(18, true, at(0)), Duration::ZERO);
        assert_eq!(tracker.observe(18, true, at(60)), Duration::from_secs(60));
        assert_eq!(tracker.observe(18, true, at(200)), Duration::from_secs(200));

        // The nonce moved: start over.
        assert_eq!(tracker.observe(19, true, at(210)), Duration::ZERO);
        assert_eq!(tracker.observe(19, true, at(220)), Duration::from_secs(10));

        // Nothing in flight: an idle signer is never stalled.
        assert_eq!(tracker.observe(19, false, at(400)), Duration::ZERO);
        assert_eq!(tracker.observe(19, false, at(800)), Duration::ZERO);
        assert_eq!(tracker.observe(19, true, at(810)), Duration::ZERO);
    }

    #[test]
    fn the_chain_nonce_is_read_only_with_work_in_flight() {
        assert_eq!(settled_nonce(None, 18), None);
        assert_eq!(settled_nonce(Some(18), 18), Some(18));
        // Someone else sent with the same key, so the chain is ahead.
        assert_eq!(settled_nonce(Some(20), 18), Some(20));
        assert_eq!(settled_nonce(Some(18), 19), None);
    }

    #[test]
    fn stalled_signers_report_changes() {
        let stalled = StalledSigners::default();
        let signer = Address::repeat_byte(1);

        assert!(stalled.set(signer, true));
        assert!(!stalled.set(signer, true));
        assert_eq!(stalled.list(), vec![signer]);
        assert!(stalled.set(signer, false));
        assert!(stalled.list().is_empty());
    }
}
