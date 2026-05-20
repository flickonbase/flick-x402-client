//! Network registry.
//!
//! x402 endpoints identify a settlement chain by a keyword (e.g.
//! `"base"`). The signer needs the numeric `chainId` to construct the
//! EIP-712 domain, and the agent needs to know which RPC the
//! authorization will ultimately be settled on. We keep that mapping
//! here rather than letting the wire format dictate it directly.

use alloy::primitives::{address, Address};

use crate::error::{Error, Result};

/// A supported settlement network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    /// The keyword used in x402 wire format (`network` field).
    pub keyword: &'static str,
    /// EIP-155 chain id.
    pub chain_id: u64,
    /// Canonical USDC contract address on this chain. Used as a default
    /// when an endpoint quotes USDC without spelling out the asset; the
    /// client still trusts `accepts.asset` over this when both are
    /// present.
    pub usdc: Address,
}

impl Network {
    /// Base mainnet — the default Flick settlement chain.
    pub const BASE: Network = Network {
        keyword: "base",
        chain_id: 8453,
        usdc: address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
    };

    /// Base Sepolia testnet — used in examples and integration tests.
    pub const BASE_SEPOLIA: Network = Network {
        keyword: "base-sepolia",
        chain_id: 84532,
        usdc: address!("036CbD53842c5426634e7929541eC2318f3dCF7e"),
    };

    /// Resolve a wire-format keyword to a [`Network`].
    pub fn from_keyword(keyword: &str) -> Result<Network> {
        match keyword {
            "base" => Ok(Network::BASE),
            "base-sepolia" => Ok(Network::BASE_SEPOLIA),
            other => Err(Error::UnsupportedNetwork(other.to_string())),
        }
    }
}
