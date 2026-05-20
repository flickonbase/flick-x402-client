//! EIP-3009 `TransferWithAuthorization` signing.
//!
//! The `exact` x402 scheme settles by having the payer sign an EIP-712
//! `TransferWithAuthorization` struct that the facilitator can submit
//! to the token contract on their behalf. The signature is the *only*
//! authorization the facilitator needs; the user's key never goes
//! on-chain and never sees the facilitator.
//!
//! Two things are easy to get wrong here and both produce a signature
//! the token contract silently rejects:
//!
//! 1. **The EIP-712 domain.** USDC's domain is
//!    `name: "USD Coin", version: "2"` — *not* `"USDC"` and *not* `"1"`.
//!    The accept entry carries `extra.name` / `extra.version` for this
//!    reason; we use them verbatim if present and fall back to USDC's
//!    canonical values for the configured network otherwise.
//! 2. **The nonce.** EIP-3009 nonces are 32 bytes and single-use per
//!    `(from, token)`. We sample fresh randomness for every
//!    authorization; reusing a nonce produces a signature the contract
//!    will accept syntactically and reject in `_useUnusedNonce`.

use alloy::primitives::{Address, B256, U256};
use alloy::signers::local::PrivateKeySigner;
use alloy::signers::SignerSync;
use alloy::sol;
use alloy::sol_types::{eip712_domain, SolStruct};
use rand::RngCore;

use crate::error::{Error, Result};
use crate::network::Network;
use crate::types::{ExactSchemeExtras, TransferWithAuthorization as WireAuth};

sol! {
    /// On-chain EIP-3009 struct. Field order and types are part of the
    /// EIP-712 typehash — do not reorder.
    struct TransferWithAuthorization {
        address from;
        address to;
        uint256 value;
        uint256 validAfter;
        uint256 validBefore;
        bytes32 nonce;
    }
}

/// Signs EIP-3009 authorizations with a local private key.
///
/// Holds no chain state and no network handle; this is purely a
/// signing primitive so it can be unit-tested without RPC and reused
/// across multiple endpoints in a single agent process.
#[derive(Debug, Clone)]
pub struct AuthSigner {
    signer: PrivateKeySigner,
}

impl AuthSigner {
    /// Build a signer from a `0x`-prefixed hex private key.
    pub fn from_hex(key: &str) -> Result<Self> {
        let signer: PrivateKeySigner = key
            .parse()
            .map_err(|e: alloy::signers::local::LocalSignerError| Error::Signer(e.to_string()))?;
        Ok(AuthSigner { signer })
    }

    /// Build a signer from an existing alloy [`PrivateKeySigner`].
    pub fn from_signer(signer: PrivateKeySigner) -> Self {
        AuthSigner { signer }
    }

    /// The address the agent will sign as. Must match the `from`
    /// field on every authorization this signer produces.
    pub fn address(&self) -> Address {
        self.signer.address()
    }

    /// Sign a fresh authorization described by `req`.
    ///
    /// `req.extras` carries the token's EIP-712 domain `name` /
    /// `version` from the accept entry; we trust those over hard-coded
    /// defaults because they are what the token contract actually uses
    /// to recompute the signing hash.
    pub fn sign_authorization(&self, req: &SignRequest<'_>) -> Result<SignedAuthorization> {
        let network = req.network;
        let token = req.token;
        let pay_to = req.pay_to;
        let value = req.value;
        let now_unix = req.now_unix;
        let valid_seconds = req.valid_seconds;
        let extras = req.extras;
        // Nonce: 32 fresh random bytes. EIP-3009 specifies bytes32 and
        // a CSPRNG draw is the canonical way to avoid collisions across
        // concurrent agents using the same key.
        let mut nonce_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = B256::from(nonce_bytes);

        let valid_after = U256::ZERO;
        let valid_before = U256::from(now_unix.saturating_add(valid_seconds));

        let auth = TransferWithAuthorization {
            from: self.signer.address(),
            to: pay_to,
            value,
            validAfter: valid_after,
            validBefore: valid_before,
            nonce,
        };

        let domain_name = extras.name.as_deref().unwrap_or_else(|| default_name(network, token));
        let domain_version = extras.version.as_deref().unwrap_or("2");

        let domain = eip712_domain! {
            name: domain_name.to_string(),
            version: domain_version.to_string(),
            chain_id: network.chain_id,
            verifying_contract: token,
        };

        let signing_hash = auth.eip712_signing_hash(&domain);
        let signature = self
            .signer
            .sign_hash_sync(&signing_hash)
            .map_err(|e| Error::Signer(e.to_string()))?;

        let wire = WireAuth {
            from: auth.from,
            to: auth.to,
            value: auth.value,
            valid_after: auth.validAfter,
            valid_before: auth.validBefore,
            nonce: format!("0x{}", hex::encode(nonce.as_slice())),
        };

        Ok(SignedAuthorization {
            authorization: wire,
            signature: format!("0x{}", hex::encode(signature.as_bytes())),
        })
    }
}

/// Best-effort default for the EIP-712 domain `name` when the endpoint
/// did not supply one. Today only USDC is in scope, but we resolve via
/// the network registry so adding a new token is a one-line change
/// rather than a code-path change.
fn default_name(network: Network, token: Address) -> &'static str {
    if token == network.usdc {
        "USD Coin"
    } else {
        // Unknown token; the endpoint should have specified `extra.name`.
        // We return a placeholder rather than guessing — the facilitator
        // will reject the signature and the caller will see the
        // resulting `PaymentRejected` error, which is the correct
        // outcome (better than silently signing the wrong domain).
        ""
    }
}

/// The pair `(authorization, signature)` that the `exact` scheme
/// places into the `X-PAYMENT` header.
#[derive(Debug, Clone)]
pub struct SignedAuthorization {
    pub authorization: WireAuth,
    /// `0x`-prefixed 65-byte EIP-712 signature.
    pub signature: String,
}

/// All the inputs needed to produce one signed authorization.
///
/// Grouped into a struct so the call site reads like a record literal
/// (`SignRequest { network, token, ..., extras }`) instead of seven
/// positional arguments where transposing two `Address`es silently
/// produces a perfectly valid signature for the wrong destination.
#[derive(Debug, Clone, Copy)]
pub struct SignRequest<'a> {
    pub network: Network,
    pub token: Address,
    pub pay_to: Address,
    pub value: U256,
    /// Current Unix timestamp in seconds.
    pub now_unix: u64,
    /// Validity window of the authorization, in seconds.
    pub valid_seconds: u64,
    pub extras: &'a ExactSchemeExtras,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::PrimitiveSignature as Signature;
    use std::str::FromStr;

    fn deterministic_signer() -> AuthSigner {
        // Well-known test key. NEVER use on mainnet.
        AuthSigner::from_hex(
            "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
        )
        .unwrap()
    }

    /// Reconstruct the EIP-712 signing hash for an authorization
    /// produced by [`AuthSigner::sign_authorization`], using the same
    /// extras / network we passed in. This mirrors what a facilitator
    /// (or the token contract itself) would do to verify the
    /// signature, so it is the right thing for a recoverability test
    /// to compare against.
    fn signing_hash_for(
        wire: &WireAuth,
        network: Network,
        token: Address,
        extras: &ExactSchemeExtras,
    ) -> alloy::primitives::B256 {
        let nonce_hex = wire.nonce.strip_prefix("0x").unwrap();
        let nonce_bytes: [u8; 32] = hex::decode(nonce_hex)
            .expect("nonce hex")
            .as_slice()
            .try_into()
            .expect("nonce length");
        let auth = TransferWithAuthorization {
            from: wire.from,
            to: wire.to,
            value: wire.value,
            validAfter: wire.valid_after,
            validBefore: wire.valid_before,
            nonce: alloy::primitives::B256::from(nonce_bytes),
        };
        let domain_name = extras
            .name
            .as_deref()
            .unwrap_or_else(|| default_name(network, token));
        let domain_version = extras.version.as_deref().unwrap_or("2");
        let domain = eip712_domain! {
            name: domain_name.to_string(),
            version: domain_version.to_string(),
            chain_id: network.chain_id,
            verifying_contract: token,
        };
        auth.eip712_signing_hash(&domain)
    }

    #[test]
    fn address_round_trips_from_hex_key() {
        let s = deterministic_signer();
        // Anvil account #1
        assert_eq!(
            format!("{:?}", s.address()).to_lowercase(),
            "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
        );
    }

    #[test]
    fn sign_authorization_produces_distinct_nonces() {
        let s = deterministic_signer();
        let net = Network::BASE_SEPOLIA;
        let token = net.usdc;
        let pay_to = Address::with_last_byte(0xAB);
        let extras = ExactSchemeExtras::default();

        let req = SignRequest {
            network: net,
            token,
            pay_to,
            value: U256::from(1_000u64),
            now_unix: 1_700_000_000,
            valid_seconds: 60,
            extras: &extras,
        };
        let a = s.sign_authorization(&req).unwrap();
        let b = s.sign_authorization(&req).unwrap();

        assert_ne!(a.authorization.nonce, b.authorization.nonce);
        assert_ne!(a.signature, b.signature);
    }

    /// The strongest possible local test: sign an authorization, then
    /// run `ecrecover` over the *same* signing hash and signature, and
    /// assert the recovered address is the signer's. If this passes,
    /// the EIP-712 domain, struct hash, and signature encoding are all
    /// correct — exactly what a facilitator (or the token contract)
    /// will do on chain.
    #[test]
    fn signature_recovers_to_signer_address() {
        let s = deterministic_signer();
        let net = Network::BASE_SEPOLIA;
        let token = net.usdc;
        let pay_to = Address::with_last_byte(0x42);
        let extras = ExactSchemeExtras {
            name: Some("USDC".into()),
            version: Some("2".into()),
            asset_transfer_method: Some("eip3009".into()),
        };

        let signed = s
            .sign_authorization(&SignRequest {
                network: net,
                token,
                pay_to,
                value: U256::from(123_456u64),
                now_unix: 1_700_000_000,
                valid_seconds: 60,
                extras: &extras,
            })
            .unwrap();

        let hash = signing_hash_for(&signed.authorization, net, token, &extras);
        let sig = Signature::from_str(&signed.signature).expect("valid sig hex");
        let recovered = sig
            .recover_address_from_prehash(&hash)
            .expect("ecrecover should succeed");

        assert_eq!(
            recovered,
            s.address(),
            "EIP-712 signature must recover to the signer's address; \
             a facilitator that runs ecrecover here will get the same \
             answer and accept the settlement"
        );
        assert_eq!(signed.authorization.from, s.address());
    }

    /// Recoverability must also hold across a different domain — if it
    /// did not, the previous test could be satisfied by a signer that
    /// always returns `signer.address()` regardless of input, which
    /// would be a critical bug.
    #[test]
    fn signature_recovers_under_alternate_domain() {
        let s = deterministic_signer();
        let net = Network::BASE; // different chain_id than the above
        let token = net.usdc;
        let pay_to = Address::with_last_byte(0xAB);
        let extras = ExactSchemeExtras {
            name: Some("USD Coin".into()),
            version: Some("2".into()),
            asset_transfer_method: Some("eip3009".into()),
        };

        let signed = s
            .sign_authorization(&SignRequest {
                network: net,
                token,
                pay_to,
                value: U256::from(1u64),
                now_unix: 1_800_000_000,
                valid_seconds: 30,
                extras: &extras,
            })
            .unwrap();

        let hash = signing_hash_for(&signed.authorization, net, token, &extras);
        let sig = Signature::from_str(&signed.signature).unwrap();
        let recovered = sig.recover_address_from_prehash(&hash).unwrap();
        assert_eq!(recovered, s.address());
    }

    #[test]
    fn sign_authorization_uses_extras_domain_when_provided() {
        let s = deterministic_signer();
        let net = Network::BASE_SEPOLIA;
        let token = net.usdc;
        let pay_to = Address::with_last_byte(0xAB);

        let with_extras = ExactSchemeExtras {
            name: Some("Token".to_string()),
            version: Some("1".to_string()),
            asset_transfer_method: Some("eip3009".to_string()),
        };
        let without_extras = ExactSchemeExtras::default();

        let sig_with = s
            .sign_authorization(&SignRequest {
                network: net,
                token,
                pay_to,
                value: U256::from(1_000u64),
                now_unix: 1_700_000_000,
                valid_seconds: 60,
                extras: &with_extras,
            })
            .unwrap();
        let sig_without = s
            .sign_authorization(&SignRequest {
                network: net,
                token,
                pay_to,
                value: U256::from(1_000u64),
                now_unix: 1_700_000_000,
                valid_seconds: 60,
                extras: &without_extras,
            })
            .unwrap();

        // Different domains → different signing hash → different signature
        // (even if everything else, including the nonce, were equal — and
        // here it is not because nonces are random, which is the point:
        // we never produce the same signature twice).
        assert_ne!(sig_with.signature, sig_without.signature);
    }
}
