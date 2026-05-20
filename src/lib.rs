//! # flick-x402-client
//!
//! Autonomous per-request HTTP 402 payment client for the
//! [Flick](https://flickonbase.com) security agent.
//!
//! ## What this crate is
//!
//! A Rust implementation of the client side of the
//! [x402 protocol](https://docs.flickonbase.com) — the payment primitive
//! that lets the Flick agent autonomously fund every Guard, Audit, and
//! Watch call without an account, API key, or subscription.
//!
//! Concretely, this crate:
//!
//! * issues HTTP requests against x402-compatible endpoints,
//! * parses the `402 Payment Required` challenge,
//! * checks a cumulative-spend budget gate (the `s + p ≤ B` invariant
//!   from §13 of the Flick whitepaper),
//! * signs an EIP-3009 `TransferWithAuthorization` on Ethereum
//!   Layer 2 (Base by default),
//! * re-issues the request with an `X-PAYMENT` header,
//! * commits the spend on success, refunds on failure.
//!
//! ## What this crate is **not**
//!
//! * Not a custodial wallet. The signer is a local key; the crate
//!   never touches RPC outside the explicit settlement path.
//! * Not a facilitator. It does not submit transactions on-chain;
//!   the endpoint (or its facilitator) does, and the crate verifies
//!   the resulting receipt.
//! * Not an L1 client. Settlement is on an L2 (Base by default) and
//!   the [`network::Network`] registry is the single place to add
//!   support for additional chains.
//!
//! ## Minimum example
//!
//! ```no_run
//! use flick_x402_client::{AuthSigner, Budget, X402Client};
//! use alloy::primitives::U256;
//!
//! # async fn run() -> anyhow::Result<()> {
//! let signer = AuthSigner::from_hex(std::env::var("FLICK_AGENT_KEY")?.as_str())?;
//! let budget = Budget::new(U256::from(10_000_000u64));   // 10 USDC ceiling
//!
//! let client = X402Client::builder()
//!     .signer(signer)
//!     .budget(budget)
//!     .build()?;
//!
//! let resp = client.get("https://api.flickonbase.com/audit/0xabc").await?;
//! let body: serde_json::Value = resp.json().await?;
//! println!("{body}");
//! # Ok(()) }
//! ```

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]
#![warn(missing_debug_implementations)]

pub mod budget;
pub mod client;
pub mod error;
pub mod network;
pub mod policy;
pub mod signer;
pub mod types;

pub use budget::{Budget, BudgetReservation};
pub use client::{PaidResponse, X402Client, X402ClientBuilder};
pub use error::{Error, Result};
pub use network::Network;
pub use policy::{
    AllowAllPolicy, AllowListPolicy, MaxPricePolicy, Policy, PolicyChain, PolicyDecision,
    RequireScheme,
};
pub use signer::{AuthSigner, SignRequest, SignedAuthorization};
pub use types::{
    Challenge, ExactSchemeExtras, ExactSchemePayload, PaymentPayload, PaymentReceipt,
    PaymentRequirements, TransferWithAuthorization, ASSET_TRANSFER_EIP3009, SCHEME_EXACT,
    X402_VERSION,
};
