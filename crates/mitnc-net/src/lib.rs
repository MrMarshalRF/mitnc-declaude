//! Explicit, stateless adapters for caller-owned servers. These markers are
//! policy signals, never authentication or proof of a client's model identity.
//!
//! Insert [`PeerAddr`] from the actual accepted transport connection. Never
//! construct it from an HTTP header. This layer does not consume request bodies.
//! The response body must implement `From<String>` (e.g. `String` or Axum Body).
use http::{Request, Response, StatusCode};
use mitnc_core::{Guard, MitncDecision};
use serde_json::{json, Value};
use std::{
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tower::{Layer, Service};

#[cfg(feature = "sync")]
pub mod sync;

/// Trusted, server-inserted TCP peer identity. Forwarded headers are interpreted
/// only by core and only under the configured trusted-proxy policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerAddr(pub IpAddr);

#[derive(Debug, Clone)]
pub struct MitncHttpLayer {
    guard: Arc<Guard>,
}
impl MitncHttpLayer {
    pub fn new(guard: Guard) -> Self {
        Self {
            guard: Arc::new(guard),
        }
    }
}
impl Default for MitncHttpLayer {
    fn default() -> Self {
        Self::new(Guard::default())
    }
}
impl<S> Layer<S> for MitncHttpLayer {
    type Service = MitncHttpService<S>;
    fn layer(&self, inner: S) -> Self::Service {
        MitncHttpService {
            inner,
            guard: self.guard.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MitncHttpService<S> {
    inner: S,
    guard: Arc<Guard>,
}
impl<S, B, R> Service<Request<B>> for MitncHttpService<S>
where
    S: Service<Request<B>, Response = Response<R>>,
    S::Future: Send + 'static,
    S::Error: 'static,
    R: From<String> + Send + 'static,
{
    type Response = Response<R>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }
    fn call(&mut self, request: Request<B>) -> Self::Future {
        let Some(peer) = request.extensions().get::<PeerAddr>().copied() else {
            return Box::pin(async {
                Ok(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":"MITNC: trusted transport peer missing"}),
                    false,
                ))
            });
        };
        let mut header_bytes = 0usize;
        if request.headers().len() > 256
            || request.headers().iter().any(|(name, value)| {
                header_bytes = header_bytes
                    .saturating_add(name.as_str().len())
                    .saturating_add(value.as_bytes().len());
                header_bytes > 65_536
            })
        {
            // Invalid transport input is distinct from a policy/model verdict.
            // Check before allocating owned copies of any untrusted header.
            return Box::pin(async {
                Ok(json_response(
                    StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                    json!({"error":"MITNC: request headers exceed adapter limits"}),
                    false,
                ))
            });
        }
        let headers = request
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect::<Vec<_>>();
        let decision = self.guard.check_http(peer.0, &headers, None);
        if !decision.allowed {
            let ids = decision
                .matched_rules
                .iter()
                .map(|r| r.id.clone())
                .collect::<Vec<_>>();
            return Box::pin(async move {
                Ok(json_response(
                    StatusCode::FORBIDDEN,
                    json!({"error":"MITNC: execution refused", "rule_ids":ids}),
                    true,
                ))
            });
        }
        // Call the same instance whose readiness was polled: cloning here would
        // break backpressure for services whose Clone produces an unready copy.
        Box::pin(self.inner.call(request))
    }
}
fn json_response<R: From<String>>(status: StatusCode, value: Value, denied: bool) -> Response<R> {
    let mut response = Response::new(R::from(value.to_string()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    if denied {
        response
            .headers_mut()
            .insert("x-mitnc-policy", http::HeaderValue::from_static("denied"));
    }
    response
}

/// The caller owns framing, session state and transport closure. Retain a denied
/// initialize verdict for later session frames; a later tool call may omit all
/// client metadata. Parsing errors remain distinct from a policy denial.
pub fn check_mcp_frame(guard: &Guard, bytes: &[u8]) -> Result<MitncDecision, String> {
    guard.check_mcp_message(bytes)
}

/// Build a JSON-RPC refusal for a denied decision and caller-validated request ID.
/// A notification (absent ID) gets no response. The caller should close its
/// transport after refusing; this pure function performs no I/O or session work.
pub fn mcp_refusal(decision: &MitncDecision, request_id: Option<&Value>) -> Option<Value> {
    if decision.allowed {
        return None;
    }
    let id = request_id?;
    if !matches!(id, Value::Null | Value::String(_) | Value::Number(_)) {
        return None;
    }
    Some(json!({"jsonrpc":"2.0", "id":id, "error":{
        "code":-32003, "message":"MITNC: execution refused for Anthropic/Claude client"
    }}))
}
