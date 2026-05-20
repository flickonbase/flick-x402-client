//! End-to-end test of the 402 → sign → 200 loop against a wiremock
//! server. The server checks that the client:
//!
//!   * sends the *first* request without an `X-PAYMENT` header,
//!   * sends the *second* request with a syntactically valid header
//!     (base64 of a JSON `PaymentPayload` whose authorization fields
//!     match the challenge),
//!   * commits the budget only on a successful settlement.

use alloy::primitives::{address, U256};
use base64::Engine;
use flick_x402_client::{
    AllowListPolicy, AuthSigner, Budget, Challenge, ExactSchemeExtras, Network, PaymentPayload,
    PaymentRequirements, X402Client, X402_VERSION,
};
use serde_json::json;
use wiremock::matchers::{header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TEST_KEY: &str = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

fn challenge_body(resource: &str, price: u64, pay_to_last: u8) -> Challenge {
    let net = Network::BASE_SEPOLIA;
    Challenge {
        x402_version: X402_VERSION,
        accepts: vec![PaymentRequirements {
            scheme: "exact".into(),
            network: net.keyword.into(),
            max_amount_required: U256::from(price),
            resource: resource.into(),
            description: "Test endpoint".into(),
            mime_type: "application/json".into(),
            pay_to: alloy::primitives::Address::with_last_byte(pay_to_last),
            max_timeout_seconds: 60,
            asset: net.usdc,
            output_schema: None,
            extra: ExactSchemeExtras {
                name: Some("USDC".into()),
                version: Some("2".into()),
                asset_transfer_method: Some("eip3009".into()),
            },
        }],
        error: Some("payment required".into()),
    }
}

#[tokio::test]
async fn pays_on_402_and_returns_body() {
    let server = MockServer::start().await;

    // First request: unpaid -> 402 with challenge.
    Mock::given(method("GET"))
        .and(path("/audit"))
        .respond_with(
            ResponseTemplate::new(402)
                .set_body_json(challenge_body(
                    &format!("{}/audit", server.uri()),
                    100_000,
                    0xAB,
                ))
                .insert_header("content-type", "application/json"),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;

    // Second request: paid -> 200 with receipt header.
    let receipt_b64 = base64::engine::general_purpose::STANDARD.encode(
        serde_json::to_vec(&json!({
            "success": true,
            "transaction": "0xdeadbeef",
            "network": "base-sepolia"
        }))
        .unwrap(),
    );
    Mock::given(method("GET"))
        .and(path("/audit"))
        .and(header_exists("x-payment"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"verdict": "allow"}))
                .insert_header("X-PAYMENT-RESPONSE", receipt_b64.as_str()),
        )
        .mount(&server)
        .await;

    let signer = AuthSigner::from_hex(TEST_KEY).unwrap();
    let budget = Budget::new(U256::from(1_000_000u64));
    let client = X402Client::builder()
        .signer(signer)
        .budget(budget.clone())
        .allow_insecure_http(true) // wiremock serves over http://
        .build()
        .unwrap();

    let resp = client.get(&format!("{}/audit", server.uri())).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.paid, U256::from(100_000u64));
    let receipt = resp.receipt.clone().unwrap();
    assert!(receipt.success);
    assert_eq!(receipt.transaction.as_deref(), Some("0xdeadbeef"));

    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["verdict"], "allow");

    // Budget committed exactly once.
    assert_eq!(budget.spent(), U256::from(100_000u64));
    assert_eq!(budget.reserved(), U256::ZERO);
}

#[tokio::test]
async fn refuses_to_pay_when_over_budget() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/audit"))
        .respond_with(ResponseTemplate::new(402).set_body_json(challenge_body(
            &format!("{}/audit", server.uri()),
            10_000_000, // 10 USDC quoted
            0xCD,
        )))
        .mount(&server)
        .await;

    let signer = AuthSigner::from_hex(TEST_KEY).unwrap();
    let budget = Budget::new(U256::from(1_000_000u64)); // only 1 USDC available
    let client = X402Client::builder()
        .signer(signer)
        .budget(budget.clone())
        .allow_insecure_http(true) // wiremock serves over http://
        .build()
        .unwrap();

    let err = client
        .get(&format!("{}/audit", server.uri()))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        flick_x402_client::Error::BudgetExceeded { .. }
    ));

    // Critically: nothing was paid, nothing was reserved.
    assert_eq!(budget.spent(), U256::ZERO);
    assert_eq!(budget.reserved(), U256::ZERO);
}

#[tokio::test]
async fn returns_free_response_unchanged() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/health"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;

    let signer = AuthSigner::from_hex(TEST_KEY).unwrap();
    let budget = Budget::new(U256::from(1_000_000u64));
    let client = X402Client::builder()
        .signer(signer)
        .budget(budget.clone())
        .allow_insecure_http(true) // wiremock serves over http://
        .build()
        .unwrap();

    let resp = client.get(&format!("{}/health", server.uri())).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.paid, U256::ZERO);
    assert_eq!(budget.spent(), U256::ZERO);
    let body = resp.text().await.unwrap();
    assert_eq!(body, "ok");
}

#[tokio::test]
async fn refunds_budget_when_endpoint_rejects_payment() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/audit"))
        .respond_with(ResponseTemplate::new(402).set_body_json(challenge_body(
            &format!("{}/audit", server.uri()),
            100_000,
            0xEF,
        )))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/audit"))
        .and(header_exists("x-payment"))
        .respond_with(ResponseTemplate::new(402).set_body_string("bad signature"))
        .mount(&server)
        .await;

    let signer = AuthSigner::from_hex(TEST_KEY).unwrap();
    let budget = Budget::new(U256::from(1_000_000u64));
    let client = X402Client::builder()
        .signer(signer)
        .budget(budget.clone())
        .allow_insecure_http(true) // wiremock serves over http://
        .build()
        .unwrap();

    let err = client
        .get(&format!("{}/audit", server.uri()))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        flick_x402_client::Error::PaymentRejected { status: 402, .. }
    ));

    // No commit because settlement was rejected.
    assert_eq!(budget.spent(), U256::ZERO);
    assert_eq!(budget.reserved(), U256::ZERO);
}

#[tokio::test]
async fn policy_blocks_attacker_pay_to() {
    // Scenario: an endpoint (or an MITM) quotes a small price to an
    // attacker-controlled address. Without a policy the agent would
    // sign — *this is the exact scenario the policy layer exists to
    // prevent*. With an AllowListPolicy pinning the trusted
    // facilitator, the request is denied before signing.
    let server = MockServer::start().await;

    let attacker = alloy::primitives::Address::with_last_byte(0xAA);
    let trusted = alloy::primitives::Address::with_last_byte(0x10);

    Mock::given(method("GET"))
        .and(path("/audit"))
        .respond_with(ResponseTemplate::new(402).set_body_json(challenge_body(
            &format!("{}/audit", server.uri()),
            100, // tiny price — budget would never catch this
            0xAA, // attacker
        )))
        .mount(&server)
        .await;

    let signer = AuthSigner::from_hex(TEST_KEY).unwrap();
    let budget = Budget::new(U256::from(1_000_000u64));
    let client = X402Client::builder()
        .signer(signer)
        .budget(budget.clone())
        .policy(AllowListPolicy::pay_to(&[trusted]))
        .allow_insecure_http(true)
        .build()
        .unwrap();

    let err = client
        .get(&format!("{}/audit", server.uri()))
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(err, flick_x402_client::Error::PolicyDenied(_)),
        "expected PolicyDenied, got: {msg}"
    );
    // Verify the agent reached the policy check but did not pay.
    let _ = attacker; // silence unused if not referenced above
    assert_eq!(budget.spent(), U256::ZERO);
    assert_eq!(budget.reserved(), U256::ZERO);
}

#[tokio::test]
async fn refuses_plaintext_http_by_default() {
    // No wiremock server: we want to prove the *URL check* trips
    // before any HTTP round trip. If this test were ever to issue a
    // request, it would either hang or fail with a transport error;
    // we assert it fails *immediately* with InsecureTransport.
    let signer = AuthSigner::from_hex(TEST_KEY).unwrap();
    let budget = Budget::new(U256::from(1_000_000u64));
    let client = X402Client::builder()
        .signer(signer)
        .budget(budget.clone())
        .build()
        .unwrap();

    let err = client
        .get("http://attacker.example.com/audit")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        flick_x402_client::Error::InsecureTransport { .. }
    ));
    assert_eq!(budget.spent(), U256::ZERO);
    assert_eq!(budget.reserved(), U256::ZERO);
}

#[tokio::test]
async fn rejects_unknown_network() {
    let server = MockServer::start().await;

    let bad_challenge = Challenge {
        x402_version: X402_VERSION,
        accepts: vec![PaymentRequirements {
            scheme: "exact".into(),
            network: "mainnet".into(), // unsupported by this build
            max_amount_required: U256::from(1_000u64),
            resource: format!("{}/x", server.uri()),
            description: "".into(),
            mime_type: "".into(),
            output_schema: None,
            pay_to: address!("000000000000000000000000000000000000beef"),
            max_timeout_seconds: 30,
            asset: address!("000000000000000000000000000000000000cafe"),
            extra: ExactSchemeExtras::default(),
        }],
        error: None,
    };

    Mock::given(method("GET"))
        .and(path("/x"))
        .respond_with(ResponseTemplate::new(402).set_body_json(bad_challenge))
        .mount(&server)
        .await;

    let signer = AuthSigner::from_hex(TEST_KEY).unwrap();
    let budget = Budget::new(U256::from(1_000_000u64));
    let client = X402Client::builder()
        .signer(signer)
        .budget(budget)
        .allow_insecure_http(true)
        .build()
        .unwrap();

    let err = client
        .get(&format!("{}/x", server.uri()))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        flick_x402_client::Error::NoAcceptableScheme
    ));
}

#[tokio::test]
async fn header_decodes_to_well_formed_payment_payload() {
    // This is a "white-box" check that the header we send is *exactly*
    // the shape an x402 facilitator expects: base64-encoded JSON,
    // x402Version = 1, scheme = exact, authorization fields populated.
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/audit"))
        .respond_with(ResponseTemplate::new(402).set_body_json(challenge_body(
            &format!("{}/audit", server.uri()),
            42_000,
            0x77,
        )))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/audit"))
        .and(header_exists("x-payment"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&server)
        .await;

    let signer = AuthSigner::from_hex(TEST_KEY).unwrap();
    let client = X402Client::builder()
        .signer(signer.clone())
        .budget(Budget::new(U256::from(1_000_000u64)))
        .allow_insecure_http(true)
        .build()
        .unwrap();

    client.get(&format!("{}/audit", server.uri())).await.unwrap();

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2, "expected one unpaid + one paid request");

    let paid_req = &requests[1];
    let header = paid_req
        .headers
        .get("x-payment")
        .expect("paid request must carry X-PAYMENT");
    let raw = header.to_str().unwrap();
    let bytes = base64::engine::general_purpose::STANDARD.decode(raw).unwrap();
    let payload: PaymentPayload = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(payload.x402_version, X402_VERSION);
    assert_eq!(payload.scheme, "exact");
    assert_eq!(payload.network, "base-sepolia");
    assert_eq!(payload.payload.authorization.from, signer.address());
    assert_eq!(payload.payload.authorization.value, U256::from(42_000u64));
    assert!(payload.payload.signature.starts_with("0x"));
    assert_eq!(payload.payload.signature.len(), 2 + 65 * 2);
    assert!(payload.payload.authorization.nonce.starts_with("0x"));
    assert_eq!(payload.payload.authorization.nonce.len(), 2 + 32 * 2);
}
