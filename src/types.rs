//! Wire types for the x402 protocol.
//!
//! These types mirror the JSON shape described in the x402 specification.
//! They are intentionally permissive on decode (extra fields are ignored)
//! and strict on encode (we emit exactly the canonical field set so a
//! facilitator does not reject our payload for stray keys).

use alloy::primitives::{Address, U256};
use serde::{Deserialize, Serialize};
use serde_with::{serde_as, DisplayFromStr};

/// The protocol version this client speaks. Sent in every paid request
/// and expected to match the version offered by the endpoint.
pub const X402_VERSION: u8 = 1;

/// The settlement scheme this client implements. `exact` means the
/// caller pays exactly the quoted amount via EIP-3009
/// `TransferWithAuthorization`. Other schemes (streaming, escrow) are
/// out of scope for this crate.
pub const SCHEME_EXACT: &str = "exact";

/// Top-level body returned with an HTTP 402 response.
///
/// ```json
/// {
///   "x402Version": 1,
///   "accepts": [ PaymentRequirements, ... ],
///   "error": "X-PAYMENT header is required"
/// }
/// ```
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Challenge {
    #[serde(rename = "x402Version")]
    pub x402_version: u8,
    pub accepts: Vec<PaymentRequirements>,
    #[serde(default)]
    pub error: Option<String>,
}

/// One concrete offer the endpoint will accept payment under.
///
/// An endpoint may offer multiple `accepts` (e.g. USDC on Base and USDC
/// on Optimism); the client selects the first one it can fulfill.
#[serde_as]
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PaymentRequirements {
    /// Settlement scheme. We only support [`SCHEME_EXACT`].
    pub scheme: String,
    /// Chain id keyword, e.g. `"base"`, `"base-sepolia"`, `"optimism"`.
    /// Resolved to a numeric chain id by [`crate::network::Network`].
    pub network: String,
    /// Maximum amount the endpoint will accept for this request, in the
    /// smallest unit of [`Self::asset`]. The agent pays exactly this
    /// amount under the `exact` scheme.
    #[serde_as(as = "DisplayFromStr")]
    #[serde(rename = "maxAmountRequired")]
    pub max_amount_required: U256,
    /// The URL the user is paying to access. Echoed back in the
    /// authorization for replay protection at the endpoint.
    pub resource: String,
    /// Human-readable description shown to the user / policy layer.
    #[serde(default)]
    pub description: String,
    /// MIME type of the resource the endpoint will deliver after payment.
    #[serde(default, rename = "mimeType")]
    pub mime_type: String,
    /// Optional JSON Schema describing the response body. Carried
    /// through opaquely; the client does not validate against it but
    /// the policy layer may.
    #[serde(default, rename = "outputSchema")]
    pub output_schema: Option<serde_json::Value>,
    /// Address the funds settle to.
    #[serde(rename = "payTo")]
    pub pay_to: Address,
    /// How long, in seconds, the authorization remains valid. The client
    /// constructs `validBefore = now + maxTimeoutSeconds`.
    #[serde(rename = "maxTimeoutSeconds")]
    pub max_timeout_seconds: u64,
    /// ERC-20 token contract address used for settlement.
    pub asset: Address,
    /// Scheme-specific extra fields. For `exact` over EIP-3009 this
    /// carries the EIP-712 domain `name` and `version` of the token,
    /// because USDC uses `name: "USD Coin"` / `version: "2"` and we
    /// must reproduce them verbatim in the signing domain.
    #[serde(default)]
    pub extra: ExactSchemeExtras,
}

/// Token-specific extras carried in `accepts.extra`.
///
/// `name` / `version` are part of the token contract's EIP-712 domain
/// separator and **must** be reproduced exactly during signing —
/// getting them wrong produces a signature the token contract will not
/// recognize, and the facilitator will reject the settlement.
///
/// `assetTransferMethod` selects between the asset-transfer primitives
/// the spec allows for the `exact` scheme on EVM (`eip3009`, `permit2`,
/// `erc7710`). This client only implements `eip3009`; any other value
/// surfaces as [`crate::Error::NoAcceptableScheme`].
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ExactSchemeExtras {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default, rename = "assetTransferMethod")]
    pub asset_transfer_method: Option<String>,
}

/// The asset-transfer primitive this client implements. Compared
/// against `extra.assetTransferMethod` if the endpoint specifies one.
pub const ASSET_TRANSFER_EIP3009: &str = "eip3009";

/// The value the client base64-encodes into the `X-PAYMENT` header on
/// the second (paid) request.
///
/// ```json
/// {
///   "x402Version": 1,
///   "scheme": "exact",
///   "network": "base",
///   "payload": { "signature": "0x...", "authorization": { ... } }
/// }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentPayload {
    #[serde(rename = "x402Version")]
    pub x402_version: u8,
    pub scheme: String,
    pub network: String,
    pub payload: ExactSchemePayload,
}

/// Payload for the `exact` scheme: an EIP-3009 authorization plus its
/// EIP-712 signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExactSchemePayload {
    /// `0x`-prefixed 65-byte EIP-712 signature over [`Self::authorization`].
    pub signature: String,
    pub authorization: TransferWithAuthorization,
}

/// EIP-3009 authorization fields, exactly as they appear in the token
/// contract's `transferWithAuthorization(...)` call.
///
/// Numeric fields are serialized as decimal strings because they are
/// `uint256` on-chain and JSON numbers cannot represent that range.
#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferWithAuthorization {
    pub from: Address,
    pub to: Address,
    #[serde_as(as = "DisplayFromStr")]
    pub value: U256,
    /// Unix seconds; the authorization is invalid before this time.
    #[serde_as(as = "DisplayFromStr")]
    #[serde(rename = "validAfter")]
    pub valid_after: U256,
    /// Unix seconds; the authorization is invalid at or after this time.
    #[serde_as(as = "DisplayFromStr")]
    #[serde(rename = "validBefore")]
    pub valid_before: U256,
    /// `0x`-prefixed 32-byte nonce. Single-use per (from, token).
    pub nonce: String,
}

/// Settlement receipt the endpoint returns in the `X-PAYMENT-RESPONSE`
/// header (base64-encoded JSON) when the paid request succeeds.
///
/// Field names match the x402 spec's `SettlementResponse` verbatim
/// — see `specs/x402-specification-v1.md §5.3.2` in the Coinbase x402
/// repository. Stored on the [`crate::PaidResponse`] so the agent's
/// accumulator can record the actual settled tx and payer for audit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentReceipt {
    pub success: bool,
    /// `0x`-prefixed transaction hash on the settlement chain. The
    /// spec field is literally named `transaction` — not `txHash`.
    #[serde(default)]
    pub transaction: Option<String>,
    /// Reason the settlement failed, when `success` is false.
    #[serde(default, rename = "errorReason")]
    pub error_reason: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub payer: Option<Address>,
}
