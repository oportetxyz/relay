mod coingecko;
pub use coingecko::*;
mod defillama;

/// List of supported coin fetchers.
#[derive(Debug, Eq, PartialEq, Hash)]
pub enum PriceFetcher {
    /// CoinGecko, with DefiLlama as its fallback.
    CoinGecko,
}
