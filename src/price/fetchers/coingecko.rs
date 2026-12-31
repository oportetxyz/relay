use super::defillama::{self, DEFILLAMA_URL};
use crate::{
    config::RelayConfig,
    price::{PriceFetcher, oracle::PriceOracleMessage},
    types::AssetUid,
};
use eyre::{WrapErr, bail};
use itertools::Itertools;
use metrics::counter;
use reqwest::{Client, Url};
use std::{
    collections::HashMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc;
use tracing::{error, trace, warn};

const COINGECKO_URL: &str = "https://pro-api.coingecko.com/api/v3";

/// Each fetch costs one CoinGecko credit, refused ones included, whether or not anyone is using
/// the relay. Every 60 seconds took 44,640 of the plan's 100,000 a month.
const PRICE_FETCH_INTERVAL: Duration = Duration::from_secs(300);

/// Wait after a fetch in which no source gave any price.
const PRICE_RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// Without it one hung request would stop price updates for good.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// CoinGecko price fetcher, with DefiLlama for the coins CoinGecko does not price.
#[derive(Debug)]
pub struct CoinGecko {
    /// HTTP client shared by both sources.
    client: Client,
    /// Base URL of the CoinGecko API.
    coingecko_url: String,
    /// Base URL of the DefiLlama API.
    defillama_url: String,
    /// CoinGecko API key.
    api_key: String,
    /// Price oracle sender used to update the price.
    update_tx: mpsc::UnboundedSender<PriceOracleMessage>,
    /// A map of coin IDs to asset UIDs.
    ///
    /// Note that multiple asset UIDs might share the same underlying token. This is especially
    /// true if the relay runs two environments (mainnet and testnet).
    assets: HashMap<String, Vec<AssetUid>>,
}

impl CoinGecko {
    /// Creates a new [`CoinGecko`] instance.
    pub fn new(
        api_key: String,
        update_tx: mpsc::UnboundedSender<PriceOracleMessage>,
        assets: HashMap<String, Vec<AssetUid>>,
    ) -> reqwest::Result<Self> {
        Ok(Self {
            client: Client::builder().timeout(REQUEST_TIMEOUT).build()?,
            coingecko_url: COINGECKO_URL.to_string(),
            defillama_url: DEFILLAMA_URL.to_string(),
            api_key,
            update_tx,
            assets,
        })
    }

    /// Spawns a task that keeps [`PriceOracle`](crate::price::PriceOracle) fed with the prices of
    /// all tokens.
    pub fn launch(update_tx: mpsc::UnboundedSender<PriceOracleMessage>, config: &RelayConfig) {
        if Self::api_key().is_empty() {
            warn!("GECKO_API environment variable not set, CoinGecko price fetcher will not run");
            return;
        }
        let mut assets: HashMap<String, Vec<AssetUid>> = HashMap::new();
        for (uid, _) in config.chains.values().flat_map(|chain| chain.assets.iter()) {
            let remapped = config
                .pricefeed
                .coingecko
                .remapping
                .get(uid)
                .cloned()
                .unwrap_or(uid.as_str().into());
            assets.entry(remapped).or_default().push(uid.clone());
        }

        let gecko = match Self::new(Self::api_key(), update_tx, assets) {
            Ok(gecko) => gecko,
            Err(err) => {
                error!(%err, "Failed to build the price client, no prices will be fetched");
                return;
            }
        };

        tokio::spawn(async move {
            loop {
                let wait = if gecko.update_prices().await {
                    PRICE_FETCH_INTERVAL
                } else {
                    PRICE_RETRY_INTERVAL
                };
                tokio::time::sleep(wait).await;
            }
        });
    }

    /// Returns the API key for CoinGecko.
    fn api_key() -> String {
        std::env::var("GECKO_API").unwrap_or_default()
    }

    /// Updates inner token prices. Returns whether any source gave a price.
    async fn update_prices(&self) -> bool {
        let timestamp = Instant::now();

        let mut by_coin = match self.fetch_coingecko().await {
            Ok(prices) => {
                counter!("coingecko.last_update").absolute(
                    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
                );
                prices
            }
            Err(err) => {
                error!(?err, "Failed to fetch prices from CoinGecko");
                HashMap::new()
            }
        };

        let missing: Vec<_> = self
            .assets
            .keys()
            .map(String::as_str)
            .filter(|id| !by_coin.contains_key(*id))
            .collect();
        if !missing.is_empty() {
            match defillama::fetch(&self.client, &self.defillama_url, &missing).await {
                Ok(prices) => {
                    warn!(
                        ?missing,
                        found = prices.len(),
                        "CoinGecko gave no price, asked DefiLlama"
                    );
                    by_coin.extend(prices);
                }
                Err(err) => error!(?err, ?missing, "Failed to fetch prices from DefiLlama"),
            }
        }

        let prices: Vec<_> = self
            .assets
            .iter()
            .filter_map(|(coin_id, uids)| {
                let price = *by_coin.get(coin_id)?;
                trace!(tokens = ?uids, usd_price = price, "Fetched USD price for tokens");
                Some(uids.iter().cloned().map(move |uid| (uid, price)))
            })
            .flatten()
            .collect();

        if prices.is_empty() {
            return false;
        }

        let _ = self.update_tx.send(PriceOracleMessage::UpdateUsd {
            fetcher: PriceFetcher::CoinGecko,
            prices,
            timestamp,
        });

        true
    }

    /// Fetches USD prices by coin id. A coin CoinGecko does not price is left out.
    async fn fetch_coingecko(&self) -> eyre::Result<HashMap<String, f64>> {
        let url = Url::parse_with_params(
            &format!("{}/simple/price", self.coingecko_url),
            [("ids", self.assets.keys().join(",").as_str()), ("vs_currencies", "usd")],
        )?;

        // The key goes in a header because request errors print the URL into the logs.
        let response =
            self.client.get(url).header("x-cg-pro-api-key", &self.api_key).send().await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            bail!("CoinGecko answered {status}: {body}");
        }

        let coins: HashMap<String, HashMap<String, f64>> = serde_json::from_str(&body)
            .wrap_err_with(|| format!("CoinGecko sent an unexpected body: {body}"))?;

        Ok(coins
            .into_iter()
            .filter_map(|(id, prices)| Some((id, *prices.get("usd")?)))
            .filter(|(_, price)| price.is_finite() && *price > 0.0)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    use tracing::info;

    /// What CoinGecko answers once the month's credits are spent and overage is off.
    const REFUSED: &str = r#"{"status":{"error_code":10006,"error_message":"You have reached your account's monthly credit limit."}}"#;

    /// Serves one canned answer per connection and returns the base URL.
    fn serve(status: &'static str, body: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let _ = stream.read(&mut [0; 4096]).unwrap();
                let length = body.len();
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}"
                )
                .unwrap();
            }
        });
        url
    }

    fn llama_body(coins: &[(&str, f64)]) -> String {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let coins = coins
            .iter()
            .map(|(id, price)| {
                format!(
                    r#""coingecko:{id}":{{"price":{price},"timestamp":{now},"confidence":0.99}}"#
                )
            })
            .join(",");
        format!(r#"{{"coins":{{{coins}}}}}"#)
    }

    /// Runs one update for ETH and POL against the two servers.
    async fn update(coingecko_url: String, defillama_url: String) -> Option<HashMap<String, f64>> {
        let (update_tx, mut update_rx) = mpsc::unbounded_channel();
        let assets = HashMap::from_iter([
            ("ethereum".into(), vec![AssetUid::new("ethereum".into())]),
            ("polygon-ecosystem-token".into(), vec![AssetUid::new("pol".into())]),
        ]);
        let gecko = CoinGecko {
            coingecko_url,
            defillama_url,
            ..CoinGecko::new("key".into(), update_tx, assets).unwrap()
        };

        let updated = gecko.update_prices().await;
        let sent = update_rx.try_recv().ok().map(|message| match message {
            PriceOracleMessage::UpdateUsd { prices, .. } => {
                prices.into_iter().map(|(uid, price)| (uid.as_str().to_string(), price)).collect()
            }
            other => panic!("unexpected message {other:?}"),
        });
        assert_eq!(updated, sent.is_some());
        sent
    }

    #[tokio::test]
    async fn a_refused_coingecko_call_is_priced_by_defillama() {
        let llama = llama_body(&[("ethereum", 1632.0), ("polygon-ecosystem-token", 0.057)]);
        let expected =
            HashMap::from([("ethereum".to_string(), 1632.0), ("pol".to_string(), 0.057)]);

        for status in ["429 Too Many Requests", "200 OK"] {
            let prices =
                update(serve(status, REFUSED.into()), serve("200 OK", llama.clone())).await;
            assert_eq!(prices.as_ref(), Some(&expected), "{status}");
        }
    }

    #[tokio::test]
    async fn defillama_fills_only_what_coingecko_left_out() {
        let prices = update(
            serve("200 OK", r#"{"ethereum":{"usd":1633.5},"polygon-ecosystem-token":{}}"#.into()),
            serve("200 OK", llama_body(&[("polygon-ecosystem-token", 0.057)])),
        )
        .await;

        assert_eq!(
            prices,
            Some(HashMap::from([("ethereum".to_string(), 1633.5), ("pol".to_string(), 0.057)]))
        );
    }

    #[tokio::test]
    async fn no_update_is_sent_when_both_sources_fail() {
        let down = || serve("503 Service Unavailable", String::new());
        assert_eq!(update(down(), down()).await, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn test_coingecko_usd_prices() {
        let api_key = std::env::var("GECKO_API").unwrap();
        info!("Using API key: {}", if api_key.is_empty() { "EMPTY" } else { "SET" });

        let assets = HashMap::from_iter([
            ("ethereum".into(), vec![AssetUid::new("eth".into())]),
            ("usd-coin".into(), vec![AssetUid::new("usdc".into())]),
        ]);
        let (update_tx, mut update_rx) = mpsc::unbounded_channel();
        let gecko = CoinGecko::new(api_key, update_tx, assets.clone()).unwrap();

        info!("Fetching prices...");
        assert!(gecko.update_prices().await, "Failed to fetch prices");

        let mut usd_prices = HashMap::new();

        info!("Processing messages...");
        while let Ok(msg) = update_rx.try_recv() {
            if let PriceOracleMessage::UpdateUsd { prices, .. } = msg {
                info!("Received USD prices update with {} prices", prices.len());
                for (coin, price) in prices {
                    info!("  {} -> ${}", coin, price);
                    usd_prices.insert(coin, price);
                }
            }
        }

        info!("\nFinal USD prices collected: {:?}", usd_prices);

        // Verify we got USD prices for all native coins and tokens
        for uid in assets.values().flat_map(|v| v.iter()) {
            let price = usd_prices.get(uid).copied().unwrap_or_else(|| {
                panic!("Missing USD price for {uid:?}. Got USD prices: {usd_prices:?}")
            });
            info!("Verified {} USD price: ${}", uid, price);
            assert!(price > 0.0, "Invalid USD price for {uid:?}: {price}");
        }

        println!("\nTest passed! All prices fetched successfully.");
    }
}
