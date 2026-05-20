//! The [`X402Client`] — the top-level entry point of the crate.
//!
//! The flow implemented here is the five-step settlement loop from
//! §13 of the Flick whitepaper:
//!
//! 1. Issue an unpaid request.
//! 2. Parse the `402 Payment Required` challenge.
//! 3. Check the budget gate. If it fails, return without paying.
//! 4. Sign and re-issue with the `X-PAYMENT` header.
//! 5. Update the accumulator on success.
//!
//! The loop is deliberately *non-recursive*: we send at most two HTTP
//! requests per call (one unpaid, one paid). If the endpoint returns
//! a second 402, that is treated as a [`Error::PaymentRejected`] rather
//! than an invitation to keep paying — agents must not be coerced into
//! an unbounded settlement chain.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, StatusCode};

use std::sync::Arc;

use crate::budget::Budget;
use crate::error::{Error, Result};
use crate::network::Network;
use crate::policy::{AllowAllPolicy, Policy, PolicyDecision};
use crate::signer::{AuthSigner, SignRequest};
use crate::types::{
    Challenge, ExactSchemePayload, PaymentPayload, PaymentReceipt, PaymentRequirements,
    ASSET_TRANSFER_EIP3009, SCHEME_EXACT, X402_VERSION,
};

const X_PAYMENT_RESPONSE: &str = "X-PAYMENT-RESPONSE";

/// Builder for [`X402Client`].
#[derive(Debug)]
pub struct X402ClientBuilder {
    signer: Option<AuthSigner>,
    budget: Option<Budget>,
    policy: Option<Arc<dyn Policy>>,
    http: Option<reqwest::Client>,
    default_valid_seconds: u64,
    user_agent: String,
    allow_insecure_http: bool,
}

impl Default for X402ClientBuilder {
    fn default() -> Self {
        X402ClientBuilder {
            signer: None,
            budget: None,
            policy: None,
            http: None,
            default_valid_seconds: 60,
            user_agent: format!("flick-x402-client/{}", env!("CARGO_PKG_VERSION")),
            allow_insecure_http: false,
        }
    }
}

impl X402ClientBuilder {
    pub fn signer(mut self, signer: AuthSigner) -> Self {
        self.signer = Some(signer);
        self
    }

    pub fn budget(mut self, budget: Budget) -> Self {
        self.budget = Some(budget);
        self
    }

    /// Install a [`Policy`]. Without one, the client uses
    /// [`AllowAllPolicy`] — every accept entry that the protocol
    /// filter passes is signed. Production deployments should always
    /// pin at minimum a `payTo` allow-list and a `MaxPricePolicy`.
    pub fn policy<P: Policy + 'static>(mut self, p: P) -> Self {
        self.policy = Some(Arc::new(p));
        self
    }

    /// Reuse a pre-configured [`reqwest::Client`]. If omitted, a
    /// default one is built (rustls TLS, gzip, 30s connect timeout).
    pub fn http_client(mut self, http: reqwest::Client) -> Self {
        self.http = Some(http);
        self
    }

    /// Override the default authorization validity window in seconds.
    /// The endpoint's `maxTimeoutSeconds` is still respected — we use
    /// the smaller of the two.
    pub fn default_valid_seconds(mut self, secs: u64) -> Self {
        self.default_valid_seconds = secs;
        self
    }

    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = ua.into();
        self
    }

    /// Permit `http://` URLs. **Off by default.** Use only against a
    /// local development node — sending a signed `TransferWithAuthorization`
    /// over plaintext exposes it to any on-path adversary, who can
    /// either replay it (replay protection is at the token contract,
    /// not the wire) or, more cheaply, rewrite the 402 challenge so
    /// `payTo` is theirs.
    pub fn allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    pub fn build(self) -> Result<X402Client> {
        let signer = self
            .signer
            .ok_or_else(|| Error::Signer("no signer configured".into()))?;
        let budget = self.budget.unwrap_or_else(|| {
            // No explicit budget = no spending. Safer default than
            // "unbounded".
            Budget::new(alloy::primitives::U256::ZERO)
        });
        let http = match self.http {
            Some(c) => c,
            None => reqwest::Client::builder()
                .user_agent(&self.user_agent)
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(30))
                .build()?,
        };
        let policy = self
            .policy
            .unwrap_or_else(|| Arc::new(AllowAllPolicy) as Arc<dyn Policy>);
        Ok(X402Client {
            signer,
            budget,
            policy,
            http,
            default_valid_seconds: self.default_valid_seconds,
            allow_insecure_http: self.allow_insecure_http,
        })
    }
}

/// The autonomous per-request payment client.
///
/// Clone is cheap — every field is either `Arc`-backed or trivially
/// copyable — so this is safe to share across the agent's components
/// (Guard / Audit / Watch) without serializing requests through a
/// single instance.
#[derive(Debug, Clone)]
pub struct X402Client {
    signer: AuthSigner,
    budget: Budget,
    policy: Arc<dyn Policy>,
    http: reqwest::Client,
    default_valid_seconds: u64,
    allow_insecure_http: bool,
}

impl X402Client {
    /// Start configuring a new client.
    pub fn builder() -> X402ClientBuilder {
        X402ClientBuilder::default()
    }

    /// The agent's signing address. Funds at this address are what the
    /// client will spend.
    pub fn payer(&self) -> alloy::primitives::Address {
        self.signer.address()
    }

    /// Read-only access to the shared budget.
    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Issue a paid GET request. Convenience for the common case.
    pub async fn get(&self, url: &str) -> Result<PaidResponse> {
        self.request(Method::GET, url, None).await
    }

    /// Issue a paid POST request with a JSON body.
    pub async fn post_json<T: serde::Serialize>(
        &self,
        url: &str,
        body: &T,
    ) -> Result<PaidResponse> {
        let bytes = serde_json::to_vec(body)?;
        self.request(Method::POST, url, Some(bytes)).await
    }

    /// Issue a paid request. Handles the full unpaid→402→paid loop.
    ///
    /// Returns a [`PaidResponse`] on success. The settlement receipt,
    /// if the endpoint emitted one, is on the response. The budget has
    /// already been committed by the time this returns `Ok`.
    pub async fn request(
        &self,
        method: Method,
        url: &str,
        body: Option<Vec<u8>>,
    ) -> Result<PaidResponse> {
        // Step 0: transport check. Refuse `http://` unless explicitly
        // opted in. Do this before the first request so a malicious
        // endpoint cannot rely on us "trying anyway."
        self.check_transport(url)?;

        // Step 1: unpaid request.
        let unpaid = self.send_once(&method, url, body.clone(), None).await?;

        if unpaid.status() != StatusCode::PAYMENT_REQUIRED {
            // Endpoint did not ask for payment. This is a legitimate
            // outcome — some endpoints expose free probes — and we
            // return the response as-is with no settlement.
            tracing::debug!(status = %unpaid.status(), "endpoint returned without 402; no payment");
            return Ok(PaidResponse {
                response: unpaid,
                receipt: None,
                paid: alloy::primitives::U256::ZERO,
            });
        }

        // Step 2: parse challenge.
        let challenge_bytes = unpaid.bytes().await?;
        let challenge: Challenge = serde_json::from_slice(&challenge_bytes).map_err(|e| {
            Error::MalformedChallenge(format!("could not decode 402 body as JSON: {e}"))
        })?;
        if challenge.x402_version != X402_VERSION {
            return Err(Error::MalformedChallenge(format!(
                "unsupported x402 version: got {}, expected {}",
                challenge.x402_version, X402_VERSION
            )));
        }

        // Step 3: select an accept entry we can satisfy.
        let accept = self.select_accept(&challenge.accepts)?;
        let network = Network::from_keyword(&accept.network)?;

        // Step 3.5: policy check. We do this *after* the protocol
        // filter (so the policy never sees garbage that select_accept
        // already rejected) and *before* the budget reservation (so a
        // policy denial does not move the accumulator).
        if let PolicyDecision::Deny(reason) = self.policy.evaluate(accept) {
            return Err(Error::PolicyDenied(reason));
        }

        // Step 4: reserve against the budget.
        let reservation = self.budget.reserve(accept.max_amount_required)?;

        // Step 5: sign authorization.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let valid_seconds = self.default_valid_seconds.min(accept.max_timeout_seconds);
        let signed = self.signer.sign_authorization(&SignRequest {
            network,
            token: accept.asset,
            pay_to: accept.pay_to,
            value: accept.max_amount_required,
            now_unix: now,
            valid_seconds,
            extras: &accept.extra,
        })?;

        let payload = PaymentPayload {
            x402_version: X402_VERSION,
            scheme: SCHEME_EXACT.to_string(),
            network: accept.network.clone(),
            payload: ExactSchemePayload {
                signature: signed.signature,
                authorization: signed.authorization,
            },
        };
        let header_value = encode_payment_header(&payload)?;

        // Step 6: paid request.
        let paid = self
            .send_once(&method, url, body, Some(header_value))
            .await?;

        if paid.status() == StatusCode::PAYMENT_REQUIRED {
            // The endpoint replied 402 *again* despite a signed
            // authorization. That means the facilitator rejected the
            // signature (wrong domain, replayed nonce, insufficient
            // balance, etc.). Refund the reservation and surface a
            // clear, non-retryable error.
            drop(reservation);
            let body = paid.text().await.unwrap_or_default();
            return Err(Error::PaymentRejected {
                status: 402,
                reason: body,
            });
        }
        if !paid.status().is_success() {
            // Some other failure after payment. We can't know whether
            // settlement actually happened on-chain — the safe thing
            // is to *not* commit the reservation (refund) and surface
            // the failure. A facilitator that takes payment and
            // returns 5xx is broken; the right response is to stop
            // calling it, not to absorb the loss.
            drop(reservation);
            let status = paid.status();
            let body = paid.text().await.unwrap_or_default();
            return Err(Error::PaymentRejected {
                status: status.as_u16(),
                reason: body,
            });
        }

        // Step 7: parse receipt, if any.
        let receipt = paid
            .headers()
            .get(X_PAYMENT_RESPONSE)
            .and_then(|v| v.to_str().ok().map(str::to_owned))
            .and_then(|raw| decode_receipt(&raw).ok());

        // Step 8: commit the budget. Settlement is final from our side.
        let paid_amount = reservation.price();
        reservation.commit();

        Ok(PaidResponse {
            response: paid,
            receipt,
            paid: paid_amount,
        })
    }

    /// Pick the first accept entry we can settle. Filters by:
    ///   (1) scheme is `exact`,
    ///   (2) network is supported by the registry,
    ///   (3) `extra.assetTransferMethod` is either absent (legacy
    ///       endpoints) or equal to `eip3009` — this client does not
    ///       implement `permit2` or `erc7710`.
    fn select_accept<'a>(
        &self,
        accepts: &'a [PaymentRequirements],
    ) -> Result<&'a PaymentRequirements> {
        accepts
            .iter()
            .find(|a| {
                a.scheme == SCHEME_EXACT
                    && Network::from_keyword(&a.network).is_ok()
                    && a.extra
                        .asset_transfer_method
                        .as_deref()
                        .map_or(true, |m| m == ASSET_TRANSFER_EIP3009)
            })
            .ok_or(Error::NoAcceptableScheme)
    }

    fn check_transport(&self, url: &str) -> Result<()> {
        let parsed = url::Url::parse(url)?;
        match parsed.scheme() {
            "https" => Ok(()),
            "http" if self.allow_insecure_http => Ok(()),
            "http" => Err(Error::InsecureTransport {
                url: url.to_string(),
            }),
            other => Err(Error::InsecureTransport {
                url: format!("unsupported scheme `{other}` in `{url}`"),
            }),
        }
    }

    async fn send_once(
        &self,
        method: &Method,
        url: &str,
        body: Option<Vec<u8>>,
        payment_header: Option<HeaderValue>,
    ) -> Result<reqwest::Response> {
        let mut req = self.http.request(method.clone(), url);
        if let Some(body) = body {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        if let Some(val) = payment_header {
            req = req.header(HeaderName::from_static("x-payment"), val);
        }
        Ok(req.send().await?)
    }
}

fn encode_payment_header(payload: &PaymentPayload) -> Result<HeaderValue> {
    let json = serde_json::to_vec(payload)?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&json);
    HeaderValue::from_str(&b64).map_err(|e| {
        Error::MalformedChallenge(format!("could not build X-PAYMENT header value: {e}"))
    })
}

fn decode_receipt(raw: &str) -> Result<PaymentReceipt> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw.as_bytes())
        .map_err(|e| Error::MalformedChallenge(format!("X-PAYMENT-RESPONSE not base64: {e}")))?;
    let r: PaymentReceipt = serde_json::from_slice(&bytes)?;
    Ok(r)
}

/// The result of a successful paid request.
#[derive(Debug)]
pub struct PaidResponse {
    pub response: reqwest::Response,
    pub receipt: Option<PaymentReceipt>,
    /// Amount actually committed to the budget for this request.
    pub paid: alloy::primitives::U256,
}

impl PaidResponse {
    /// Convenience: status code of the underlying response.
    pub fn status(&self) -> StatusCode {
        self.response.status()
    }

    /// Consume and deserialize the body as JSON.
    pub async fn json<T: serde::de::DeserializeOwned>(self) -> Result<T> {
        Ok(self.response.json().await?)
    }

    /// Consume and return the body as bytes.
    pub async fn bytes(self) -> Result<bytes::Bytes> {
        Ok(self.response.bytes().await?)
    }

    /// Consume and return the body as a UTF-8 string.
    pub async fn text(self) -> Result<String> {
        Ok(self.response.text().await?)
    }

    /// Borrow the response headers without consuming the body.
    pub fn headers(&self) -> &HeaderMap {
        self.response.headers()
    }
}
