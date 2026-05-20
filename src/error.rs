//! Error types for the x402 client.
//!
//! The error hierarchy is intentionally narrow. A consumer of this crate
//! cares about three things, in this order:
//!
//! 1. *Did the agent refuse to pay?* — budget gate, no matching accept,
//!    price exceeded its ceiling. These are [`Error::BudgetExceeded`],
//!    [`Error::NoAcceptableScheme`], [`Error::PriceTooHigh`].
//! 2. *Did the network or counterparty fail?* — HTTP, malformed challenge,
//!    facilitator rejection. These are [`Error::Http`],
//!    [`Error::MalformedChallenge`], [`Error::PaymentRejected`].
//! 3. *Did signing fail?* — local key error, missing chain config.
//!    These are [`Error::Signer`], [`Error::UnsupportedNetwork`].
//!
//! Anything else is a bug in this crate, not a runtime condition.

use thiserror::Error;

/// Top-level error type for [`crate::X402Client`] operations.
#[derive(Debug, Error)]
pub enum Error {
    /// The agent's [`crate::policy::Policy`] rejected this accept
    /// entry. Distinct from [`Self::BudgetExceeded`] because the cause
    /// is structural (wrong `payTo`, wrong scheme, etc.), not a
    /// transient ledger condition — retrying with more headroom will
    /// not help.
    #[error("policy denied request: {0}")]
    PolicyDenied(String),

    /// The agent declined to pay because doing so would push cumulative
    /// spend above the configured budget. The agent **did not** issue the
    /// payment; the caller is expected to surface this to the policy layer
    /// rather than retry blindly.
    #[error("budget exceeded: would spend {requested} on top of {already_spent}, budget is {budget}")]
    BudgetExceeded {
        /// Cumulative spend before this request, in the smallest unit of
        /// the configured asset (e.g. micro-USDC for USDC on Base).
        already_spent: alloy::primitives::U256,
        /// Price quoted by the endpoint for this request.
        requested: alloy::primitives::U256,
        /// Configured budget ceiling.
        budget: alloy::primitives::U256,
    },

    /// The endpoint returned a 402 challenge, but none of the offered
    /// `accepts` entries match a (network, asset, scheme) we know how to
    /// settle. The caller should treat this as "no compatible provider"
    /// rather than a transient failure.
    #[error("no acceptable payment scheme offered by endpoint")]
    NoAcceptableScheme,

    /// The matched accept entry's price exceeded the configured
    /// per-request ceiling. Distinct from [`Error::BudgetExceeded`] because
    /// this is a *single-call* limit, not a cumulative one.
    #[error("price {price} exceeds per-request ceiling {ceiling}")]
    PriceTooHigh {
        price: alloy::primitives::U256,
        ceiling: alloy::primitives::U256,
    },

    /// The 402 response body did not parse as a valid x402 challenge,
    /// or required fields were missing.
    #[error("malformed x402 challenge: {0}")]
    MalformedChallenge(String),

    /// We paid, but the endpoint rejected the payment. This is final;
    /// retrying with the same authorization will fail because EIP-3009
    /// nonces are single-use.
    #[error("payment rejected by endpoint (status {status}): {reason}")]
    PaymentRejected { status: u16, reason: String },

    /// The endpoint asked for a network or asset we do not have
    /// configuration for (no chain id, no domain, etc.).
    #[error("unsupported network or asset: {0}")]
    UnsupportedNetwork(String),

    /// Local signing failed. Almost always indicates a malformed
    /// private key or a hardware-signer device error.
    #[error("signer error: {0}")]
    Signer(String),

    /// Transport-level HTTP failure (connect, timeout, TLS).
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    /// JSON encode/decode failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// URL parse failure.
    #[error("url error: {0}")]
    Url(#[from] url::ParseError),

    /// The target URL is not `https://`. We refuse to send a signed
    /// payment authorization over plaintext HTTP regardless of what the
    /// endpoint claims, because an in-path adversary can replace the
    /// challenge with one that diverts `payTo` to themselves. Explicit
    /// opt-in is available via [`crate::X402ClientBuilder::allow_insecure_http`]
    /// for local development against an Anvil node.
    #[error("refusing to send a paid request over plaintext HTTP: {url}")]
    InsecureTransport { url: String },
}

/// Convenience [`Result`] alias.
pub type Result<T> = std::result::Result<T, Error>;
