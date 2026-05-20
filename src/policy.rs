//! Payment policy: the gate between "the endpoint asked us to pay X
//! to Y" and "we actually sign that authorization."
//!
//! The budget gate ([`crate::budget::Budget`]) answers *how much*. The
//! policy answers *to whom* and *under what conditions*. They are
//! separate because they fail differently: an over-budget request is a
//! transient policy outcome ("come back when you have headroom"), but a
//! disallowed `payTo` is structural — the endpoint is either
//! misconfigured or hostile, and retrying does not help.
//!
//! ## Why this exists
//!
//! Without a policy, the client would dutifully sign whatever
//! `payTo` the endpoint quoted. An attacker who controls (or
//! man-in-the-middles) the endpoint can return a 402 with
//! `payTo: <attacker_address>` and `maxAmountRequired: 1`. The agent
//! signs, the facilitator settles, the attacker walks away with one
//! cent of every paid request against that hostname. The budget gate
//! does *not* catch this — the price is small. Only a policy that
//! pins or constrains `payTo` does.
//!
//! ## Composition
//!
//! Policies compose via [`PolicyChain`]: every policy in the chain
//! must approve, and the first rejection short-circuits. The intended
//! pattern is a small, opinionated chain at the application layer:
//!
//! ```ignore
//! let policy = PolicyChain::new()
//!     .and(MaxPricePolicy::new(U256::from(1_000_000u64)))   // 1 USDC
//!     .and(AllowListPolicy::pay_to(&[trusted_facilitator]))
//!     .and(RequireScheme::exact_eip3009());
//! ```

use alloy::primitives::{Address, U256};
use std::fmt;
use std::sync::Arc;

use crate::types::{PaymentRequirements, ASSET_TRANSFER_EIP3009, SCHEME_EXACT};

/// The decision a policy returns when inspecting an accept entry.
#[derive(Debug, Clone)]
pub enum PolicyDecision {
    /// The agent may proceed to sign and pay.
    Allow,
    /// The agent must not pay. The reason is propagated through
    /// [`crate::Error::PolicyDenied`] so the caller can log or surface
    /// it; it is *not* shown to the endpoint.
    Deny(String),
}

/// A pluggable check evaluated against the parsed
/// [`PaymentRequirements`] *before* any authorization is signed.
///
/// Trait objects are used (rather than generics) because the
/// [`crate::X402Client`] holds the policy by `Arc<dyn Policy>` so it
/// can be swapped or shared across instances without changing the
/// client's type.
pub trait Policy: fmt::Debug + Send + Sync {
    fn evaluate(&self, req: &PaymentRequirements) -> PolicyDecision;
}

/// The default policy: allow anything the rest of the client already
/// accepts. Used when the caller does not configure a policy
/// explicitly; preserves the v0.1 behaviour for existing consumers.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllPolicy;

impl Policy for AllowAllPolicy {
    fn evaluate(&self, _req: &PaymentRequirements) -> PolicyDecision {
        PolicyDecision::Allow
    }
}

/// Allow only accepts whose `payTo` is in the configured list.
///
/// This is the policy that closes the "hostile endpoint quoting an
/// attacker's address" attack. Pin the addresses of facilitators
/// you've vetted; everything else is denied.
#[derive(Debug, Clone)]
pub struct AllowListPolicy {
    allowed: Vec<Address>,
}

impl AllowListPolicy {
    pub fn pay_to(addresses: &[Address]) -> Self {
        AllowListPolicy {
            allowed: addresses.to_vec(),
        }
    }
}

impl Policy for AllowListPolicy {
    fn evaluate(&self, req: &PaymentRequirements) -> PolicyDecision {
        if self.allowed.contains(&req.pay_to) {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny(format!(
                "payTo {:?} is not in the allow-list",
                req.pay_to
            ))
        }
    }
}

/// Reject any accept whose price exceeds `ceiling`. Distinct from
/// [`crate::budget::Budget`]'s per-request ceiling because policies
/// can be composed in a chain that varies by URL/host/etc.; the
/// budget is a single global gate.
#[derive(Debug, Clone, Copy)]
pub struct MaxPricePolicy {
    ceiling: U256,
}

impl MaxPricePolicy {
    pub fn new(ceiling: U256) -> Self {
        MaxPricePolicy { ceiling }
    }
}

impl Policy for MaxPricePolicy {
    fn evaluate(&self, req: &PaymentRequirements) -> PolicyDecision {
        if req.max_amount_required <= self.ceiling {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny(format!(
                "price {} exceeds policy ceiling {}",
                req.max_amount_required, self.ceiling
            ))
        }
    }
}

/// Require a specific scheme + asset-transfer method pair. The
/// client-level scheme filter already rejects non-`exact`, but this
/// is the place to lock in stricter requirements (e.g. "only
/// `eip3009`, never `permit2`").
#[derive(Debug, Clone)]
pub struct RequireScheme {
    scheme: String,
    asset_transfer_method: Option<String>,
}

impl RequireScheme {
    pub fn exact_eip3009() -> Self {
        RequireScheme {
            scheme: SCHEME_EXACT.into(),
            asset_transfer_method: Some(ASSET_TRANSFER_EIP3009.into()),
        }
    }
}

impl Policy for RequireScheme {
    fn evaluate(&self, req: &PaymentRequirements) -> PolicyDecision {
        if req.scheme != self.scheme {
            return PolicyDecision::Deny(format!(
                "scheme {:?} does not match required {:?}",
                req.scheme, self.scheme
            ));
        }
        if let Some(want) = &self.asset_transfer_method {
            let got = req.extra.asset_transfer_method.as_deref();
            if got.is_some() && got != Some(want.as_str()) {
                return PolicyDecision::Deny(format!(
                    "assetTransferMethod {got:?} does not match required {want:?}",
                ));
            }
        }
        PolicyDecision::Allow
    }
}

/// A composite policy that delegates to every inner policy in turn
/// and short-circuits on the first denial.
#[derive(Default, Clone)]
pub struct PolicyChain {
    inner: Vec<Arc<dyn Policy>>,
}

impl fmt::Debug for PolicyChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PolicyChain({} policies)", self.inner.len())
    }
}

impl PolicyChain {
    pub fn new() -> Self {
        PolicyChain::default()
    }

    pub fn and<P: Policy + 'static>(mut self, p: P) -> Self {
        self.inner.push(Arc::new(p));
        self
    }
}

impl Policy for PolicyChain {
    fn evaluate(&self, req: &PaymentRequirements) -> PolicyDecision {
        for p in &self.inner {
            if let PolicyDecision::Deny(reason) = p.evaluate(req) {
                return PolicyDecision::Deny(reason);
            }
        }
        PolicyDecision::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ExactSchemeExtras;
    use alloy::primitives::address;

    fn req(pay_to: Address, value: u64) -> PaymentRequirements {
        PaymentRequirements {
            scheme: "exact".into(),
            network: "base".into(),
            max_amount_required: U256::from(value),
            resource: "https://x".into(),
            description: "".into(),
            mime_type: "".into(),
            output_schema: None,
            pay_to,
            max_timeout_seconds: 60,
            asset: address!("0000000000000000000000000000000000000001"),
            extra: ExactSchemeExtras {
                asset_transfer_method: Some("eip3009".into()),
                ..Default::default()
            },
        }
    }

    #[test]
    fn allow_list_blocks_unknown_pay_to() {
        let allowed = address!("000000000000000000000000000000000000000a");
        let other = address!("000000000000000000000000000000000000000b");
        let p = AllowListPolicy::pay_to(&[allowed]);
        assert!(matches!(p.evaluate(&req(allowed, 1)), PolicyDecision::Allow));
        assert!(matches!(p.evaluate(&req(other, 1)), PolicyDecision::Deny(_)));
    }

    #[test]
    fn max_price_blocks_overpay() {
        let p = MaxPricePolicy::new(U256::from(100u64));
        assert!(matches!(
            p.evaluate(&req(Address::ZERO, 100)),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            p.evaluate(&req(Address::ZERO, 101)),
            PolicyDecision::Deny(_)
        ));
    }

    #[test]
    fn chain_short_circuits_on_first_denial() {
        let p = PolicyChain::new()
            .and(MaxPricePolicy::new(U256::from(50u64)))
            .and(AllowListPolicy::pay_to(&[Address::ZERO]));
        // First policy denies; second one is never consulted, but
        // both would deny anyway.
        match p.evaluate(&req(Address::ZERO, 100)) {
            PolicyDecision::Deny(reason) => {
                assert!(reason.contains("exceeds policy ceiling"));
            }
            _ => panic!("expected deny"),
        }
    }

    #[test]
    fn require_scheme_passes_matching() {
        let p = RequireScheme::exact_eip3009();
        assert!(matches!(p.evaluate(&req(Address::ZERO, 1)), PolicyDecision::Allow));
    }
}
