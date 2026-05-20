# flick-x402-client

[![CI](https://github.com/flickonbase/flick-x402-client/actions/workflows/ci.yml/badge.svg)](https://github.com/flickonbase/flick-x402-client/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.78%2B-orange.svg)](https://www.rust-lang.org)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](src/lib.rs)

> Autonomous per-request HTTP 402 payment client for the **Flick** security agent.
> Implements the [x402 protocol](https://docs.flickonbase.com) over EIP-3009 `TransferWithAuthorization` on Ethereum Layer 2.

This crate is the **self-funding** building block of the Flick agent. It is what lets the agent buy a single contract audit, a single transaction simulation, or a single threat lookup from any compatible provider — no account, no API key, no subscription — and have the cost settle on-chain in stablecoin before the response comes back.

It is the reference implementation of step 5 of the protocol described in [§13 of the Flick whitepaper](https://flickonbase.com/whitepaper.pdf): *The Payment Flow.*

---

## What it does, in one paragraph

You configure the crate with a signing key and a budget. You call `client.get(url)`. The crate sends an unpaid request; if the endpoint replies `402 Payment Required` it parses the challenge, checks that paying would not violate the budget gate `s + p ≤ B`, signs an EIP-3009 `TransferWithAuthorization` for exactly the quoted amount, base64-encodes it into an `X-PAYMENT` header, retries the request, parses the settlement receipt, and commits the spend. If anything goes wrong, the reservation is dropped and the accumulator is **not** charged. The signer never leaves your process; the user's key never goes on-chain.

---

## Why this exists

The Flick whitepaper makes one structural claim and the rest of the system follows from it: a security agent that lives in the default path of every signature must pay for the intelligence it consumes **per request**, autonomously, at machine speed, or it will not be in the default path. Accounts, keys, and monthly plans do not survive contact with an agent that has to make a decision in the wallet-prompt window without a human in the loop.

This crate is the smallest possible answer to that claim. It speaks HTTP, it speaks EIP-712, and it does nothing else.

---

## Install

```toml
[dependencies]
flick-x402-client = { git = "https://github.com/flickonbase/flick-x402-client" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

---

## Quickstart

```rust
use alloy::primitives::U256;
use flick_x402_client::{AuthSigner, Budget, X402Client};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 1. Load the agent's signing key. NEVER hard-code this.
    let signer = AuthSigner::from_hex(&std::env::var("FLICK_AGENT_KEY")?)?;

    // 2. Configure a budget: 10 USDC cumulative ceiling, 1 USDC per call.
    let budget = Budget::new(U256::from(10_000_000u64))            // 10 USDC
        .with_per_request_ceiling(U256::from(1_000_000u64));        //  1 USDC

    // 3. Build the client.
    let client = X402Client::builder()
        .signer(signer)
        .budget(budget)
        .build()?;

    // 4. Call any x402-compatible endpoint. Payment is automatic.
    let resp = client.get("https://api.flickonbase.com/audit/0xabc").await?;
    println!("status: {}",  resp.status());
    println!("paid:   {}",  resp.paid);
    println!("body:   {}",  resp.text().await?);
    Ok(())
}
```

Run the included example end-to-end:

```bash
FLICK_AGENT_KEY=0x... \
FLICK_X402_URL=https://api.example.com/some/endpoint \
cargo run --example pay_once
```

---

## Production setup — what a real config looks like

The quickstart above uses defaults that are safe to read but **not safe to deploy**. The defaults trust every `payTo` the endpoint quotes. In production you should always pin a [`Policy`](src/policy.rs):

```rust
use alloy::primitives::{address, U256};
use flick_x402_client::{
    AllowListPolicy, AuthSigner, Budget, MaxPricePolicy, PolicyChain,
    RequireScheme, X402Client,
};

let signer = AuthSigner::from_hex(&load_key_from_keystore()?)?;

// 10 USDC budget, 0.5 USDC per call.
let budget = Budget::new(U256::from(10_000_000u64))
    .with_per_request_ceiling(U256::from(500_000u64));

// The three policies every production deployment should run.
let policy = PolicyChain::new()
    // 1. Only sign for facilitators you've vetted.
    .and(AllowListPolicy::pay_to(&[
        address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        address!("00000000219ab540356cBB839Cbe05303d7705Fa"),
    ]))
    // 2. Defense-in-depth on price (the budget catches cumulative
    //    spend; this catches a single absurd quote regardless of
    //    headroom).
    .and(MaxPricePolicy::new(U256::from(500_000u64)))
    // 3. Lock the wire scheme. `exact` over `eip3009` is what this
    //    client implements; refuse to even attempt `permit2` /
    //    `erc7710` until they are reviewed and supported.
    .and(RequireScheme::exact_eip3009());

let client = X402Client::builder()
    .signer(signer)
    .budget(budget)
    .policy(policy)
    .build()?;
```

A request that violates any policy returns `Error::PolicyDenied(reason)` *before* anything is signed and *before* the budget moves. The reason string is for your logs — it is never sent to the endpoint, so it cannot be used to oracle which policy tripped.

### Why a budget gate is not enough on its own

The budget only checks *how much*. A hostile endpoint can quote `100 wei` to its own address — well under any sane per-request ceiling — and walk away with 100 wei from every paying caller. Only an `AllowListPolicy` (or equivalent) catches this. The policy layer and the budget layer fail differently (`PolicyDenied` is structural, `BudgetExceeded` is transient) and they exist to be composed, not chosen between.

---

## Design properties

These come from the whitepaper and are enforced by the crate, not just documented:

| Property                | Where it's enforced                                                                                 |
| ----------------------- | --------------------------------------------------------------------------------------------------- |
| `s ≤ B` invariant       | [`Budget::reserve`](src/budget.rs) — refuses to reserve if the projected total would exceed `B`.    |
| `payTo` integrity       | [`Policy::evaluate`](src/policy.rs) runs **before** signing and **before** the budget reservation. A hostile endpoint quoting an attacker address cannot induce a signature. |
| Plaintext refusal       | [`X402Client::check_transport`](src/client.rs) — `http://` URLs return `Error::InsecureTransport` before the first byte goes out. Opt-in for local dev only. |
| Signature integrity     | EIP-712 signature is proven recoverable to the signer's address via ecrecover in [`tests::signature_recovers_*`](src/signer.rs) — i.e. a facilitator running ecrecover will get the same answer. |
| No trust extension      | The crate signs *one* authorization for *one* request. No standing balance is delegated to anyone. |
| Refund on failure       | [`BudgetReservation::Drop`](src/budget.rs) — a reservation that never commits leaves `s` unchanged. |
| No silent re-payment    | A second 402 after a paid request is a hard error, not a retry. Agents cannot be coerced into a settlement chain. |
| Local key only          | `AuthSigner` holds a `PrivateKeySigner`. There is no RPC for signing and no remote-signer path.    |
| Per-call symmetry       | The same wire format the agent **sends** as a client is what it can **receive** as a provider. The verdict-as-a-service endpoint in the Flick whitepaper uses these same types. |

---

## What this crate is not

* **Not a wallet.** It signs; it does not custody.
* **Not a facilitator.** It does not submit transactions on-chain. The endpoint (or the facilitator the endpoint trusts) does.
* **Not an L1 client.** Settlement is on an L2 — Base by default. Adding a new chain is a one-entry change in [`src/network.rs`](src/network.rs).
* **Not a retrier.** A failed payment is final. The settlement contract enforces single-use nonces; retrying with the same authorization will fail by design.

---

## Module map

| File                | Responsibility                                                                  |
| ------------------- | ------------------------------------------------------------------------------- |
| `src/lib.rs`        | Public surface and crate-level documentation.                                   |
| `src/client.rs`     | The `X402Client` and its builder. The unpaid → 402 → paid loop lives here.      |
| `src/budget.rs`     | The `s + p ≤ B` gate, with reserve/commit/refund semantics.                     |
| `src/policy.rs`     | `payTo` allow-list, max-price, scheme pinning. Composable via `PolicyChain`.    |
| `src/signer.rs`     | EIP-712 / EIP-3009 signing of `TransferWithAuthorization`.                      |
| `src/network.rs`    | Chain-keyword → chain-id / canonical-USDC mapping.                              |
| `src/types.rs`      | Wire types for `Challenge`, `PaymentPayload`, `PaymentReceipt`.                 |
| `src/error.rs`      | Single `Error` enum, narrow on purpose.                                         |
| `examples/`         | Minimal runnable example.                                                       |
| `tests/`            | End-to-end loop against `wiremock`, plus white-box checks of the wire format.    |

---

## Testing

```bash
# Unit + integration tests (no network, no chain).
cargo test

# Lints and formatting.
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

The integration suite spins up a `wiremock` server and verifies:

* the first request is unpaid and the second carries a well-formed `X-PAYMENT` header,
* the budget commits exactly once on success,
* the budget does **not** commit when the endpoint rejects the signature,
* an over-budget call surfaces `Error::BudgetExceeded` without ever paying,
* a free response is returned unchanged,
* unknown networks surface `Error::NoAcceptableScheme`.

---

## Security notes

* **Key custody is yours.** The crate accepts a hex private key for convenience; in production load it from your platform keystore (`keychain` on macOS, `secret-service` on Linux, an HSM elsewhere) and pass it as a `PrivateKeySigner` via `AuthSigner::from_signer`.
* **The budget is a safety belt, not a vault.** It bounds spend over the lifetime of a single `Budget` instance. Persist `Budget::spent()` across agent restarts if you want a true rolling cap.
* **Reused nonces are a footgun.** This crate samples fresh CSPRNG nonces for every signature, but the *token contract* enforces single-use per `(from, token)`. Running two clients with the same key against the same endpoint is fine; replaying a payload is not.
* **HTTPS is required.** The client refuses to send a paid request to an `http://` URL — sending a signed `TransferWithAuthorization` over plaintext exposes it to an on-path adversary who can either replay it or, more cheaply, rewrite the 402 challenge so `payTo` is theirs. `allow_insecure_http(true)` exists only for local development against an Anvil node, and is *not* a flag you should set in production. TLS itself is handled by `rustls` (no OpenSSL).

---

## Roadmap

* Streaming-scheme support (`scheme: "stream"`) for very high-frequency consumers.
* Pluggable `Signer` trait for HSMs and remote signers.
* Persistent budget accumulator backed by [`sled`](https://crates.io/crates/sled) (shared with `flick-watch-daemon`).
* Settlement receipt verification against the L2 directly, not just the facilitator's claim.

---

## Project

Part of the **Flick** open-source stack:

* Website: <https://flickonbase.com>
* dApp: <https://dapp.flickonbase.com>
* Docs: <https://docs.flickonbase.com>
* Whitepaper: <https://flickonbase.com/whitepaper.pdf>
* GitHub: <https://github.com/flickonbase>
* Telegram: <https://t.me/flickonbase>
* X: <https://x.com/flickonbase>

Sibling crates:

* [`flick-guard-core`](https://github.com/flickonbase/flick-guard-core) — pre-signature transaction evaluation engine.
* [`flick-watch-daemon`](https://github.com/flickonbase/flick-watch-daemon) — continuous local monitor for standing exposure.

---

## License

MIT — see [LICENSE](LICENSE).
