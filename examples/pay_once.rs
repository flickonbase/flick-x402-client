//! Minimal end-to-end example: configure a client, pay for one
//! request, print the response.
//!
//! Run with:
//!
//! ```text
//! FLICK_AGENT_KEY=0x... \
//! FLICK_X402_URL=https://api.example.com/audit/0xabc \
//! cargo run --example pay_once
//! ```

use std::env;

use alloy::primitives::U256;
use flick_x402_client::{AuthSigner, Budget, X402Client};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "flick_x402_client=debug,info".into()),
        )
        .init();

    let key = env::var("FLICK_AGENT_KEY")
        .map_err(|_| anyhow::anyhow!("set FLICK_AGENT_KEY=0x... to the agent's signing key"))?;
    let url = env::var("FLICK_X402_URL")
        .map_err(|_| anyhow::anyhow!("set FLICK_X402_URL to the endpoint to call"))?;

    let signer = AuthSigner::from_hex(&key)?;
    println!("agent address: {:?}", signer.address());

    // 10 USDC cumulative ceiling, 1 USDC per-call ceiling.
    let budget = Budget::new(U256::from(10_000_000u64))
        .with_per_request_ceiling(U256::from(1_000_000u64));

    let client = X402Client::builder()
        .signer(signer)
        .budget(budget)
        .build()?;

    let resp = client.get(&url).await?;
    println!("status: {}", resp.status());
    println!("paid:   {} (smallest unit)", resp.paid);
    if let Some(r) = &resp.receipt {
        println!("tx:     {:?}", r.transaction);
    }
    println!("body:   {}", resp.text().await?);
    Ok(())
}
