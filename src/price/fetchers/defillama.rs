//! DefiLlama price source, used for the coins CoinGecko did not price.

use eyre::{WrapErr, ensure};
use reqwest::{Client, Url};
use serde::Deserialize;
use std::{
    collections::HashMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Keyless, and it takes CoinGecko coin ids, so the two sources share one set of ids.
pub(super) const DEFILLAMA_URL: &str = "https://coins.llama.fi";

/// DefiLlama's own score for a price, from 0 to 1. Fees are charged on these, so a price it
/// doubts is treated as missing.
const MIN_CONFIDENCE: f64 = 0.9;

/// A price DefiLlama last updated longer ago than this is treated as missing.
const MAX_PRICE_AGE: Duration = Duration::from_secs(3600);

#[derive(Debug, Deserialize)]
struct Response {
    coins: HashMap<String, Coin>,
}

#[derive(Debug, Deserialize)]
struct Coin {
    price: f64,
    timestamp: u64,
    confidence: Option<f64>,
}

/// Fetches USD prices by CoinGecko coin id. A coin without a trustworthy price is left out.
pub(super) async fn fetch(
    client: &Client,
    base_url: &str,
    ids: &[&str],
) -> eyre::Result<HashMap<String, f64>> {
    let keys = ids.iter().map(|id| format!("coingecko:{id}")).collect::<Vec<_>>().join(",");
    let url = Url::parse(&format!("{base_url}/prices/current/{keys}"))?;

    let response = client.get(url).send().await?;
    let status = response.status();
    ensure!(status.is_success(), "DefiLlama answered {status}");

    let body = response.text().await?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    parse(&body, now)
}

fn parse(body: &str, now: u64) -> eyre::Result<HashMap<String, f64>> {
    let response: Response =
        serde_json::from_str(body).wrap_err("DefiLlama sent an unexpected body")?;

    Ok(response
        .coins
        .into_iter()
        .filter(|(_, coin)| {
            coin.price.is_finite()
                && coin.price > 0.0
                && coin.confidence.is_some_and(|confidence| confidence >= MIN_CONFIDENCE)
                && now.saturating_sub(coin.timestamp) <= MAX_PRICE_AGE.as_secs()
        })
        .filter_map(|(key, coin)| Some((key.strip_prefix("coingecko:")?.to_string(), coin.price)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_prices_fit_to_charge_fees_on() {
        let now = 1_798_720_000;
        let body = r#"{"coins":{
            "coingecko:ethereum":{"price":1632.1,"timestamp":1798719938,"confidence":0.999},
            "coingecko:doubtful":{"price":2.0,"timestamp":1798719938,"confidence":0.4},
            "coingecko:unscored":{"price":2.0,"timestamp":1798719938},
            "coingecko:old":{"price":2.0,"timestamp":1798700000,"confidence":0.99},
            "coingecko:zero":{"price":0,"timestamp":1798719938,"confidence":0.99}
        }}"#;

        assert_eq!(parse(body, now).unwrap(), HashMap::from([("ethereum".to_string(), 1632.1)]));
    }
}
