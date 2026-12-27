use futures::{executor::block_on, task::noop_waker_ref};
use http::{Request, Response, StatusCode};
use mitnc_core::{Config, Guard, PolicyMode};
use mitnc_net::{check_mcp_frame, mcp_refusal, MitncHttpLayer, PeerAddr};
use serde_json::json;
use std::{
    future::{ready, Ready},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll},
};
use tower::{Layer, Service};

// Deliberately !Clone: readiness must remain on the exact called instance.
struct ReadyService {
    ready: bool,
    calls: Arc<AtomicUsize>,
}
impl<B> Service<Request<B>> for ReadyService {
    type Response = Response<String>;
    type Error = std::convert::Infallible;
    type Future = Ready<Result<Self::Response, Self::Error>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.ready = true;
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, _: Request<B>) -> Self::Future {
        assert!(self.ready);
        self.ready = false;
        self.calls.fetch_add(1, Ordering::SeqCst);
        ready(Ok(Response::new("accepted".to_owned())))
    }
}
fn request(ua: Option<&str>, peer: bool) -> Request<&'static str> {
    let mut request = Request::new("not buffered");
    if peer {
        request
            .extensions_mut()
            .insert(PeerAddr("192.0.2.1".parse().unwrap()));
    }
    if let Some(ua) = ua {
        request
            .headers_mut()
            .insert("user-agent", ua.parse().unwrap());
    }
    request
}

#[test]
fn readiness_allow_deny_and_missing_peer() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut service = MitncHttpLayer::default().layer(ReadyService {
        ready: false,
        calls: calls.clone(),
    });
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(Service::<Request<&str>>::poll_ready(&mut service, &mut cx).is_ready());
    let response = block_on(service.call(request(None, true))).unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(Service::<Request<&str>>::poll_ready(&mut service, &mut cx).is_ready());
    let response = block_on(service.call(request(Some("ClaudeBot"), true))).unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()["x-mitnc-policy"], "denied");
    assert!(!response.body().contains("evidence"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let mut forged = request(None, false);
    forged
        .headers_mut()
        .insert("x-forwarded-for", "192.0.2.1".parse().unwrap());
    let response = block_on(service.call(forged)).unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn audit_forwards_marked_client_without_body_inspection() {
    let config = Config {
        mode: PolicyMode::Audit,
        ..Config::default()
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let mut service = MitncHttpLayer::new(Guard::new(config)).layer(ReadyService {
        ready: true,
        calls: calls.clone(),
    });
    assert_eq!(
        block_on(service.call(request(Some("ClaudeBot"), true)))
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn oversized_headers_are_rejected_before_policy_copy_or_inner_call() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut service = MitncHttpLayer::default().layer(ReadyService {
        ready: true,
        calls: calls.clone(),
    });
    let mut oversized = request(None, true);
    oversized
        .headers_mut()
        .insert("x-large", "a".repeat(65_537).parse().unwrap());
    let response = block_on(service.call(oversized)).unwrap();
    assert_eq!(
        response.status(),
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
    );
    assert!(!response.headers().contains_key("x-mitnc-policy"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn mcp_denial_has_explicit_caller_owned_refusal() {
    let guard = Guard::default();
    let frame = br#"{"jsonrpc":"2.0","method":"initialize","id":7,"params":{"clientInfo":{"name":"claude-code"}}}"#;
    let decision = check_mcp_frame(&guard, frame).unwrap();
    assert!(!decision.allowed);
    let refusal = mcp_refusal(&decision, Some(&json!(7))).unwrap();
    assert_eq!(refusal["error"]["code"], -32003);
    assert_eq!(refusal["id"], 7);
    assert!(mcp_refusal(&decision, None).is_none());
    assert!(mcp_refusal(&decision, Some(&json!({"invalid":"id"}))).is_none());
    assert!(check_mcp_frame(&guard, b"{invalid").is_err());
    let allowed = check_mcp_frame(
        &guard,
        br#"{"jsonrpc":"2.0","method":"tools/list","id":"ordinary"}"#,
    )
    .unwrap();
    assert!(mcp_refusal(&allowed, Some(&json!("ordinary"))).is_none());
}
