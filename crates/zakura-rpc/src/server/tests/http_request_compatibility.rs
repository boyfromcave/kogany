//! Tests for the HTTP request compatibility middleware and JSON-RPC version mapping.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use bytes::Bytes;
use http_body::Frame;
use http_body_util::BodyExt;
use tower::{BoxError, Layer, Service};

use crate::server::{
    http::{HttpBody, HttpRequest, HttpResponse},
    http_request_compatibility::{
        convert_to_json_rpc_2, request_to_json_rpc_2, response_from_json_rpc_2,
        HttpRequestMiddleware, HttpRequestMiddlewareLayer, JsonRpc2Request, JsonRpcVersion,
    },
    jsonrpc::Body,
};

/// A body that always returns an error, simulating a TCP RST during body collection.
struct ErrorBody;

impl http_body::Body for ErrorBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(Some(Err("connection reset".into())))
    }
}

/// A mock inner service that returns a minimal JSON-RPC 2.0 response.
#[derive(Clone)]
struct MockRpcService;

impl Service<HttpRequest> for MockRpcService {
    type Response = HttpResponse;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, BoxError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: HttpRequest) -> Self::Future {
        let body = r#"{"jsonrpc":"2.0","id":1,"result":null}"#;
        let response = HttpResponse::new(HttpBody::from(body.to_string()));
        Box::pin(async { Ok(response) })
    }
}

/// Verifies that body collection errors return `Err` instead of panicking.
///
/// Previously, the middleware called `.expect()` on `body.collect().await`,
/// so a TCP RST during body reading would panic the process.
#[tokio::test]
async fn request_body_error_returns_err_instead_of_panic() {
    let request = HttpRequest::builder()
        .method("POST")
        .header("content-type", "appliion/json")
        .body(ErrorBody)
        .expect("valid request");

    let mut middleware = HttpRequestMiddleware::new(MockRpcService, None, 2_097_152);
    let result = middleware.call(request).await;

    assert!(
        result.is_err(),
        "body collection error should return Err, not panic"
    );
}

/// Verifies that a request body exceeding `max_request_body_size` is rejected.
#[tokio::test]
async fn oversized_request_body_is_rejected() {
    let limit = 64;
    let oversized = vec![b'x'; limit + 1];
    let body = HttpBody::from(oversized);
    let request = HttpRequest::builder()
        .method("POST")
        .header("content-type", "application/json")
        .body(body)
        .expect("valid request");

    let mut middleware = HttpRequestMiddleware::new(MockRpcService, None, limit);
    let result = middleware.call(request).await;

    assert!(result.is_err(), "oversized request body should be rejected");
}

/// An RPC service that answers
/// `"ok"` for a call to a method with no parameters, else `-32600`.
#[cfg(feature = "ycash")]
#[derive(Clone)]
struct ParsingRpcService;

#[cfg(feature = "ycash")]
impl crate::server::rpc_service::RpcServiceT for ParsingRpcService {
    fn call<'a>(
        &self,
        request: crate::server::jsonrpc::Request<'a>,
    ) -> impl Future<Output = crate::server::jsonrpc::MethodResponse> + Send + 'a {
        use crate::server::jsonrpc::{ErrorCode, MethodResponse};

        let no_arguments = request.method_name() == "getblockcount"
            && matches!(request.params().sequence().optional_next::<u32>(), Ok(None));
        std::future::ready(if no_arguments {
            MethodResponse::response(request.id, &Ok("ok"), usize::MAX)
        } else {
            MethodResponse::error(request.id, ErrorCode::InvalidRequest.into())
        })
    }

    fn notification<'a>(
        &self,
        _notification: crate::server::jsonrpc::Notification<'a>,
    ) -> impl Future<Output = crate::server::jsonrpc::MethodResponse> + Send + 'a {
        std::future::ready(crate::server::jsonrpc::MethodResponse::notification())
    }
}

/// Ycash (S5, yindex): ycashd takes a JSON-RPC 1.0 request whose `params` is `null`, absent or
/// `[]` alike; kogany forwards all three as a call with no parameters.
#[cfg(feature = "ycash")]
#[tokio::test]
async fn ycash_one_point_zero_null_absent_and_empty_params_are_no_arguments() {
    use http_body_util::BodyExt;
    for body in [
        r#"{"jsonrpc":"1.0","id":"yindex","method":"getblockcount","params":null}"#,
        r#"{"jsonrpc":"1.0","id":"yindex","method":"getblockcount"}"#,
        r#"{"jsonrpc":"1.0","id":"yindex","method":"getblockcount","params":[]}"#,
        r#"{"id":"yindex","method":"getblockcount","params":null}"#,
        r#"{"id":"yindex","method":"getblockcount"}"#,
    ] {
        let request = HttpRequest::builder()
            .method("POST")
            .header("content-type", "application/json")
            .body(HttpBody::from(body.to_owned()))
            .expect("valid request");
        let mut middleware = HttpRequestMiddleware::new(
            crate::server::http::JsonRpcHttpService::new(ParsingRpcService, 10, usize::MAX),
            None,
            2_097_152,
        );
        let response = middleware.call(request).await.expect("a response");
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(json["result"], "ok", "{body}: {json}");
        assert_eq!(json["error"], serde_json::Value::Null, "{body}: {json}");
    }
}

/// Ycash (beta3 item 7): an RPC service for batch tests. It answers a call with its method and
/// parameters, `nosuchmethod` with `Method not found`, and `getblock` past the tip with ycashd's
/// `Block height out of range`.
#[cfg(feature = "ycash")]
#[derive(Clone)]
struct EchoRpc;

#[cfg(feature = "ycash")]
impl crate::server::rpc_service::RpcServiceT for EchoRpc {
    fn call<'a>(
        &self,
        request: crate::server::jsonrpc::Request<'a>,
    ) -> impl Future<Output = crate::server::jsonrpc::MethodResponse> + Send + 'a {
        use crate::server::jsonrpc::{ErrorCode, ErrorObject, MethodResponse};

        let params: serde_json::Value = request
            .params
            .as_deref()
            .map_or(serde_json::Value::Null, |raw| {
                serde_json::from_str(raw.get()).expect("params are JSON")
            });
        let method = request.method_name().to_owned();
        let response = match method.as_str() {
            "nosuchmethod" => MethodResponse::error(request.id, ErrorCode::MethodNotFound.into()),
            "getblock" if params[0] == "999999999" => MethodResponse::error(
                request.id,
                ErrorObject::new(-8, "Block height out of range"),
            ),
            method => MethodResponse::response(
                request.id,
                &Ok(serde_json::json!({ "method": method, "params": params })),
                usize::MAX,
            ),
        };
        std::future::ready(response)
    }

    fn notification<'a>(
        &self,
        _notification: crate::server::jsonrpc::Notification<'a>,
    ) -> impl Future<Output = crate::server::jsonrpc::MethodResponse> + Send + 'a {
        std::future::ready(crate::server::jsonrpc::MethodResponse::notification())
    }
}

/// Ycash: sends `body` through the compatibility middleware and the JSON-RPC server, with
/// `cookie` if set, returning the response as JSON, which must have status `200`.
#[cfg(feature = "ycash")]
async fn batch_answer(
    body: &str,
    cookie: Option<crate::server::cookie::Cookie>,
    authorization: Option<String>,
) -> Result<serde_json::Value, BoxError> {
    let (status, answer) = answer_with_status(body, cookie, authorization).await?;
    assert_eq!(status, 200, "{body}");
    Ok(answer)
}

/// Ycash: sends `body` through the compatibility middleware and the JSON-RPC server, with
/// `cookie` if set, returning the response status and the response as JSON.
#[cfg(feature = "ycash")]
async fn answer_with_status(
    body: &str,
    cookie: Option<crate::server::cookie::Cookie>,
    authorization: Option<String>,
) -> Result<(hyper::StatusCode, serde_json::Value), BoxError> {
    use http_body_util::BodyExt;

    let inner = crate::server::http::JsonRpcHttpService::new(
        EchoRpc,
        crate::server::MAX_RPC_BATCH_REQUESTS,
        usize::MAX,
    );
    let mut builder = HttpRequest::builder()
        .method("POST")
        .header("content-type", "application/json");
    if let Some(authorization) = authorization {
        builder = builder.header("authorization", authorization);
    }
    let request = builder
        .body(HttpBody::from(body.to_owned()))
        .expect("valid request");
    let mut middleware = HttpRequestMiddleware::new(inner, cookie, 2_097_152);
    let response = middleware.call(request).await?;
    let status = response.status();
    let bytes = response.into_body().collect().await?.to_bytes();
    Ok((
        status,
        serde_json::from_slice(&bytes).expect("the response is JSON"),
    ))
}

/// Ycash: the HTTP status the middleware and the JSON-RPC server answer `body` with.
#[cfg(feature = "ycash")]
async fn batch_status(
    body: &str,
    cookie: Option<crate::server::cookie::Cookie>,
    authorization: Option<String>,
) -> hyper::StatusCode {
    let inner = crate::server::http::JsonRpcHttpService::new(
        EchoRpc,
        crate::server::MAX_RPC_BATCH_REQUESTS,
        usize::MAX,
    );
    let mut builder = HttpRequest::builder()
        .method("POST")
        .header("content-type", "application/json");
    if let Some(authorization) = authorization {
        builder = builder.header("authorization", authorization);
    }
    let request = builder
        .body(HttpBody::from(body.to_owned()))
        .expect("valid request");
    let mut middleware = HttpRequestMiddleware::new(inner, cookie, 2_097_152);
    middleware.call(request).await.expect("an answer").status()
}

/// Ycash: the answer ycashd gives to one entry of a batch (`JSONRPCReplyObj`,
/// `src/rpc/protocol.cpp`): exactly `result`, `error` and `id`, `result` null on an error.
#[cfg(feature = "ycash")]
fn ycashd_entry(
    id: serde_json::Value,
    result: serde_json::Value,
    error: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({ "result": result, "error": error, "id": id })
}

/// Ycash: the result [`EchoRpc`] gives.
#[cfg(feature = "ycash")]
fn echoed(method: &str, params: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "method": method, "params": params })
}

/// Ycash (beta3 item 7): the batches Inzyght sends, byte for byte (`BlockchainState.cc`
/// `update_state_on_block_event`; `ycash_rpc_client.cc` `batch_get_block_headers`, whose ids are
/// heights): entries without `"jsonrpc"`, answered as ycashd answers them, in order.
#[cfg(feature = "ycash")]
#[tokio::test]
async fn ycash_inzyght_batches_are_answered_as_ycashd_answers_them() {
    use serde_json::{json, Value};

    let state = r#"[{"id":1,"method":"getblockchaininfo","params":[]},{"id":2,"method":"getnetworkinfo","params":[]},{"id":3,"method":"getpeerinfo","params":[]},{"id":4,"method":"getmininginfo","params":[]},{"id":5,"method":"getrawmempool","params":[true]}]"#;
    let expected: Vec<Value> = [
        ("getblockchaininfo", json!([])),
        ("getnetworkinfo", json!([])),
        ("getpeerinfo", json!([])),
        ("getmininginfo", json!([])),
        ("getrawmempool", json!([true])),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (method, params))| ycashd_entry(json!(i + 1), echoed(method, params), Value::Null))
    .collect();
    let answer = batch_answer(state, None, None).await.expect("an answer");
    assert_eq!(answer, Value::Array(expected), "{answer}");

    let blocks = r#"[{"id":510000,"method":"getblock","params":["510000",1]},{"id":510001,"method":"getblock","params":["510001",1]},{"id":510002,"method":"getblock","params":["510002",1]}]"#;
    let answer = batch_answer(blocks, None, None).await.expect("an answer");
    let expected: Vec<Value> = (510_000..510_003)
        .map(|h| {
            ycashd_entry(
                json!(h),
                echoed("getblock", json!([h.to_string(), 1])),
                Value::Null,
            )
        })
        .collect();
    assert_eq!(answer, Value::Array(expected), "{answer}");
}

/// Ycash (beta3 item 7): a batch with one failing entry. The failing entry gets ycashd's error
/// shape (`result` null, the error, its id) and the others their results, in order.
#[cfg(feature = "ycash")]
#[tokio::test]
async fn ycash_one_point_zero_batch_with_a_failing_entry() {
    use serde_json::{json, Value};

    let body = r#"[{"id":510000,"method":"getblock","params":["510000",1]},{"id":999999999,"method":"getblock","params":["999999999",1]},{"id":7,"method":"nosuchmethod","params":[]}]"#;
    let answer = batch_answer(body, None, None).await.expect("an answer");
    let expected = json!([
        ycashd_entry(
            json!(510000),
            echoed("getblock", json!(["510000", 1])),
            Value::Null
        ),
        ycashd_entry(
            json!(999999999),
            Value::Null,
            json!({"code": -8, "message": "Block height out of range"})
        ),
        ycashd_entry(
            json!(7),
            Value::Null,
            json!({"code": -32601, "message": "Method not found"})
        ),
    ]);
    assert_eq!(answer, expected, "{answer}");
}

/// Ycash (beta3 item 7): a batch that mixes bitcoind-style, lightwalletd-style (`"1.0"`) and 2.0
/// entries, a 2.0 notification and an invalid entry. Each entry is answered in its own version,
/// as a single request of that version is: a 2.0 entry in 2.0, a lightwalletd entry with
/// `"jsonrpc":"1.0"`, a bitcoind entry with ycashd's keys. The notification is answered with
/// `"id": null`, as ycashd answers a request without an id; an invalid entry keeps the server's
/// 2.0 error.
#[cfg(feature = "ycash")]
#[tokio::test]
async fn ycash_mixed_one_point_zero_and_two_point_zero_batch() {
    use serde_json::{json, Value};

    let body = r#"[{"jsonrpc":"2.0","method":"getblockcount","params":[],"id":1},{"method":"getblockcount","params":[],"id":2},{"jsonrpc":"1.0","method":"getblockcount","params":[],"id":"lwd"},{"jsonrpc":"2.0","method":"getblockcount"},{"jsonrpc":"1.0","method":"getinfo","id":4},{"method":"nosuchmethod","params":[],"id":5},{"jsonrpc":"2.0","method":"nosuchmethod","params":[],"id":6},7]"#;
    let answer = batch_answer(body, None, None).await.expect("an answer");
    let not_found = json!({"code": -32601, "message": "Method not found"});
    let expected = json!([
        {"jsonrpc": "2.0", "id": 1, "result": echoed("getblockcount", json!([]))},
        ycashd_entry(json!(2), echoed("getblockcount", json!([])), Value::Null),
        {"jsonrpc": "1.0", "id": "lwd", "result": echoed("getblockcount", json!([])), "error": null},
        {"jsonrpc": "2.0", "id": null, "result": echoed("getblockcount", Value::Null)},
        {"jsonrpc": "1.0", "id": 4, "result": echoed("getinfo", Value::Null), "error": null},
        ycashd_entry(json!(5), Value::Null, not_found.clone()),
        {"jsonrpc": "2.0", "id": 6, "error": not_found},
        {"jsonrpc": "2.0", "id": null, "error": {"code": -32600, "message": "Invalid request"}},
    ]);
    assert_eq!(answer, expected, "{answer}");
}

/// Ycash (beta3 item 7): ycashd answers an empty batch with `[]` (`JSONRPCExecBatch` of no
/// entries). A batch of only 2.0 entries is answered exactly as before.
#[cfg(feature = "ycash")]
#[tokio::test]
async fn ycash_empty_batch_and_two_point_zero_batch() {
    use serde_json::json;

    for empty in ["[]", " [ ] "] {
        let answer = batch_answer(empty, None, None).await.expect("an answer");
        assert_eq!(answer, json!([]), "{empty}: {answer}");
    }

    let body = r#"[{"jsonrpc":"2.0","method":"getblockcount","params":[],"id":1},{"jsonrpc":"2.0","method":"nosuchmethod","params":[],"id":2}]"#;
    let answer = batch_answer(body, None, None).await.expect("an answer");
    assert_eq!(
        answer,
        json!([
            {"jsonrpc": "2.0", "id": 1, "result": echoed("getblockcount", json!([]))},
            {"jsonrpc": "2.0", "id": 2, "error": {"code": -32601, "message": "Method not found"}},
        ]),
        "{answer}"
    );
}

/// Ycash: a single request is answered with ycashd's HTTP status (`JSONErrorReply`,
/// `src/httprpc.cpp`): `200` for a result, `400` for an invalid request, `404` for an unknown
/// method, `500` for every other error, a body that is not JSON included. A batch is `200`, with
/// or without failing entries.
#[cfg(feature = "ycash")]
#[tokio::test]
async fn ycash_single_requests_get_ycashd_http_status() {
    use hyper::StatusCode;

    for (body, status) in [
        (
            r#"{"id":1,"method":"getblockcount","params":[]}"#,
            StatusCode::OK,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#,
            StatusCode::OK,
        ),
        (
            r#"{"id":1,"method":"nosuchmethod","params":[]}"#,
            StatusCode::NOT_FOUND,
        ),
        (
            r#"{"jsonrpc":"1.0","id":"lwd","method":"nosuchmethod","params":[]}"#,
            StatusCode::NOT_FOUND,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"nosuchmethod","params":[]}"#,
            StatusCode::NOT_FOUND,
        ),
        (r#"{"jsonrpc":"2.0","id":1}"#, StatusCode::BAD_REQUEST),
        (
            r#"{"id":1,"method":"getblock","params":["999999999",1]}"#,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (r#"{"id":1,"method":"#, StatusCode::INTERNAL_SERVER_ERROR),
        ("not json", StatusCode::INTERNAL_SERVER_ERROR),
        (
            r#"[{"id":1,"method":"nosuchmethod","params":[]}]"#,
            StatusCode::OK,
        ),
        (
            r#"[{"jsonrpc":"2.0","id":1,"method":"nosuchmethod","params":[]}]"#,
            StatusCode::OK,
        ),
    ] {
        assert_eq!(batch_status(body, None, None).await, status, "{body}");
    }
}

/// Ycash: a request whose id is an array or a boolean is a call, answered with its id, as
/// ycashd answers it (`JSONRequest::parse` takes any id), in every JSON-RPC version.
#[cfg(feature = "ycash")]
#[tokio::test]
async fn ycash_array_and_boolean_ids_are_answered_as_ycashd_answers_them() {
    use serde_json::{json, Value};

    for id in ["[1]", "[]", r#"["a",{"b":2}]"#, "true", "false"] {
        let id_value: Value = serde_json::from_str(id).expect("the id is JSON");
        let result = echoed("getblockcount", json!([]));
        for (body, expected) in [
            (
                format!(r#"{{"id":{id},"method":"getblockcount","params":[]}}"#),
                ycashd_entry(id_value.clone(), result.clone(), Value::Null),
            ),
            (
                format!(r#"{{"jsonrpc":"1.0","id":{id},"method":"getblockcount","params":[]}}"#),
                json!({"jsonrpc": "1.0", "id": id_value, "result": result, "error": null}),
            ),
            (
                format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"getblockcount","params":[]}}"#),
                json!({"jsonrpc": "2.0", "id": id_value, "result": result}),
            ),
        ] {
            let (status, answer) = answer_with_status(&body, None, None)
                .await
                .expect("an answer");
            assert_eq!(status, hyper::StatusCode::OK, "{body}");
            assert_eq!(answer, expected, "{body}");
        }

        let body = format!(r#"{{"id":{id},"method":"nosuchmethod","params":[]}}"#);
        let (status, answer) = answer_with_status(&body, None, None)
            .await
            .expect("an answer");
        assert_eq!(status, hyper::StatusCode::NOT_FOUND, "{body}");
        assert_eq!(answer["id"], id_value, "{body}");
        assert_eq!(answer["error"]["code"], -32601, "{body}");
    }
}

/// Ycash: a request without an id, or with a `null` id, is a call, answered with `"id": null` as
/// ycashd answers it (`JSONRequest::parse` reads a missing id as null; `JSONRPCReplyObj` writes
/// `result`, `error` and `id`), in every JSON-RPC version.
#[cfg(feature = "ycash")]
#[tokio::test]
async fn ycash_requests_without_an_id_are_answered() {
    use serde_json::{json, Value};

    let result = echoed("getblockcount", json!([]));
    for id in ["", r#","id":null"#] {
        for (body, expected) in [
            (
                format!(r#"{{"method":"getblockcount","params":[]{id}}}"#),
                ycashd_entry(Value::Null, result.clone(), Value::Null),
            ),
            (
                format!(r#"{{"jsonrpc":"1.0","method":"getblockcount","params":[]{id}}}"#),
                json!({"jsonrpc": "1.0", "id": null, "result": result, "error": null}),
            ),
            (
                format!(r#"{{"jsonrpc":"2.0","method":"getblockcount","params":[]{id}}}"#),
                json!({"jsonrpc": "2.0", "id": null, "result": result}),
            ),
        ] {
            let (status, answer) = answer_with_status(&body, None, None)
                .await
                .expect("an answer");
            assert_eq!(status, hyper::StatusCode::OK, "{body}");
            assert_eq!(answer, expected, "{body}");
        }

        let body = format!(r#"{{"method":"nosuchmethod","params":[]{id}}}"#);
        let (status, answer) = answer_with_status(&body, None, None)
            .await
            .expect("an answer");
        assert_eq!(status, hyper::StatusCode::NOT_FOUND, "{body}");
        assert_eq!(
            answer,
            ycashd_entry(
                Value::Null,
                Value::Null,
                json!({"code": -32601, "message": "Method not found"})
            ),
            "{body}"
        );
    }
}

/// Ycash (beta3 item 7): the limits hold for 1.0 batches. A batch above the server's entry limit
/// is refused whole, before any entry runs; an unauthenticated batch is refused; a body above the
/// size limit is refused.
#[cfg(feature = "ycash")]
#[tokio::test]
async fn ycash_one_point_zero_batch_limits_hold() {
    use serde_json::json;

    let entry = r#"{"id":1,"method":"getblockcount","params":[]}"#;
    let largest = format!(
        "[{}]",
        vec![entry; crate::server::MAX_RPC_BATCH_REQUESTS].join(",")
    );
    let answer = batch_answer(&largest, None, None).await.expect("an answer");
    assert_eq!(
        answer.as_array().map(Vec::len),
        Some(crate::server::MAX_RPC_BATCH_REQUESTS)
    );
    assert_eq!(
        answer[0],
        ycashd_entry(
            json!(1),
            echoed("getblockcount", json!([])),
            serde_json::Value::Null
        )
    );

    let too_large = format!(
        "[{}]",
        vec![entry; crate::server::MAX_RPC_BATCH_REQUESTS + 1].join(",")
    );
    // Refused whole with an error, so the status is ycashd's 500 for an error.
    let (status, answer) = answer_with_status(&too_large, None, None)
        .await
        .expect("an answer");
    assert_eq!(status, hyper::StatusCode::INTERNAL_SERVER_ERROR, "{answer}");
    assert_eq!(answer["error"]["code"], -32010, "{answer}");
    assert_eq!(answer["id"], serde_json::Value::Null, "{answer}");

    let cookie = crate::server::cookie::Cookie::default();
    let batch = format!("[{entry}]");
    assert_eq!(
        batch_status(&batch, Some(cookie.clone()), None).await,
        hyper::StatusCode::UNAUTHORIZED,
        "a batch without credentials is refused"
    );
    assert_eq!(
        batch_status(
            &batch,
            Some(cookie),
            Some(format!(
                "Basic {}",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    "__cookie__:wrong"
                )
            ))
        )
        .await,
        hyper::StatusCode::UNAUTHORIZED,
        "a batch with a wrong cookie is refused"
    );

    let request = HttpRequest::builder()
        .method("POST")
        .header("content-type", "application/json")
        .body(HttpBody::from(format!("[{entry},{entry}]")))
        .expect("valid request");
    let mut middleware = HttpRequestMiddleware::new(MockRpcService, None, entry.len());
    assert!(
        middleware.call(request).await.is_err(),
        "a batch above the body size limit is refused"
    );
}

/// Ycash (beta3 item 7, review L1 and L2): a 1.0 member whose id is not a `u64` or a string
/// (negative, fractional, above `u64`, a boolean, an object, `null`) or that has no id is not
/// turned into a 2.0 notification, which would get no answer: as ycashd does
/// (`JSONRequest::parse`), its method runs and it is answered with its id as sent, `null` for a
/// missing one.
#[cfg(feature = "ycash")]
#[tokio::test]
async fn ycash_one_point_zero_batch_members_with_ids_the_server_does_not_take() {
    use serde_json::{json, Value};

    let members = [
        r#"{"id":-1,"method":"getblockcount","params":[]}"#,
        r#"{"id":1.5,"method":"getblockcount","params":[]}"#,
        r#"{"id":18446744073709551616,"method":"getblockcount","params":[]}"#,
        r#"{"id":true,"method":"sendrawtransaction","params":["00"]}"#,
        r#"{"jsonrpc":"1.0","id":{},"method":"getblockcount","params":[]}"#,
        r#"{"id":null,"method":"getblockcount","params":[]}"#,
        r#"{"jsonrpc":"1.0","method":"getblockcount","params":[]}"#,
        r#"{"id":8,"method":"getblockcount","params":[]}"#,
    ];
    let body = format!("[{}]", members.join(","));
    let answer = batch_answer(&body, None, None).await.expect("an answer");
    let id = |json: &str| serde_json::from_str::<Value>(json).expect("the id is JSON");
    let block_count = || echoed("getblockcount", json!([]));
    let mut expected = vec![
        ycashd_entry(id("-1"), block_count(), Value::Null),
        ycashd_entry(id("1.5"), block_count(), Value::Null),
        ycashd_entry(id("18446744073709551616"), block_count(), Value::Null),
        ycashd_entry(
            id("true"),
            echoed("sendrawtransaction", json!(["00"])),
            Value::Null,
        ),
        json!({"jsonrpc": "1.0", "id": {}, "result": block_count(), "error": null}),
    ];
    expected.extend([
        ycashd_entry(Value::Null, block_count(), Value::Null),
        json!({"jsonrpc": "1.0", "id": null, "result": block_count(), "error": null}),
    ]);
    expected.push(ycashd_entry(json!(8), block_count(), Value::Null));
    assert_eq!(answer, Value::Array(expected), "{answer}");
}

/// A request with a wrong or missing cookie is answered `401 Unauthorized` with a Basic challenge,
/// as zcashd and ycashd answer, and never reaches the RPC service. Before, the middleware failed
/// the request and the server closed the connection without a response, so a client holding the
/// cookie of a previous start could not tell that it should re-read it.
#[tokio::test]
async fn wrong_cookie_is_answered_401() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    use crate::server::cookie::{self, Cookie};

    let dir = tempfile::tempdir().expect("temp dir");
    let current = Cookie::default();
    cookie::write_to_disk(&current, dir.path(), None).expect("cookie written");
    let line = std::fs::read_to_string(dir.path().join(".cookie")).expect("cookie read");
    let previous = Cookie::default();
    cookie::write_to_disk(&previous, dir.path(), Some("old")).expect("cookie written");
    let stale = std::fs::read_to_string(dir.path().join("old")).expect("cookie read");

    for auth in [
        Some(stale.trim().to_string()),
        Some("__cookie__:".to_string()),
        None,
    ] {
        let mut builder = HttpRequest::builder()
            .method("POST")
            .header("content-type", "application/json");
        if let Some(auth) = auth {
            builder = builder.header("authorization", format!("Basic {}", STANDARD.encode(auth)));
        }
        let request = builder
            .body(HttpBody::from(
                r#"{"jsonrpc":"1.0","id":1,"method":"getblockcount","params":[]}"#.to_string(),
            ))
            .expect("valid request");
        let mut middleware =
            HttpRequestMiddleware::new(PanicRpcService, Some(current.clone()), 2_097_152);
        let response = middleware
            .call(request)
            .await
            .expect("answered, not failed");
        assert_eq!(response.status(), hyper::StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get(hyper::header::WWW_AUTHENTICATE),
            Some(&hyper::header::HeaderValue::from_static(
                "Basic realm=\"jsonrpc\""
            ))
        );
    }

    // the current cookie still reaches the service
    let request = HttpRequest::builder()
        .method("POST")
        .header("content-type", "application/json")
        .header(
            "authorization",
            format!("Basic {}", STANDARD.encode(line.trim())),
        )
        .body(HttpBody::from(
            r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#.to_string(),
        ))
        .expect("valid request");
    let mut middleware = HttpRequestMiddleware::new(MockRpcService, Some(current), 2_097_152);
    let response = middleware.call(request).await.expect("answered");
    assert_eq!(response.status(), hyper::StatusCode::OK);
}

/// An inner service a refused request must never reach.
#[derive(Clone)]
struct PanicRpcService;

impl Service<HttpRequest> for PanicRpcService {
    type Response = HttpResponse;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, BoxError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: HttpRequest) -> Self::Future {
        panic!("an unauthenticated request reached the RPC service")
    }
}

/// Returns the status a middleware built from `layer` gives a request with `origin`, if set.
async fn status_for_origin(
    layer: HttpRequestMiddlewareLayer,
    origin: Option<&str>,
) -> hyper::StatusCode {
    let mut request = HttpRequest::builder()
        .method("POST")
        .header("content-type", "text/plain");
    if let Some(origin) = origin {
        request = request.header("origin", origin);
    }
    let request = request
        .body(HttpBody::from(
            r#"{"jsonrpc":"2.0","method":"getinfo","id":1}"#,
        ))
        .expect("valid request");

    layer
        .layer(MockRpcService)
        .call(request)
        .await
        .expect("the middleware answers every well-formed request")
        .status()
}

/// A listener that rejects browser requests refuses any `Origin`, including the `null` origin
/// of sandboxed and `file://` pages, but still serves clients that send none.
#[tokio::test]
async fn browser_requests_are_rejected_only_when_configured() {
    let rejecting = || HttpRequestMiddlewareLayer::new(None, 4_096).reject_browser_requests();
    for origin in ["https://attacker.example", "http://127.0.0.1:8232", "null"] {
        assert_eq!(
            status_for_origin(rejecting(), Some(origin)).await,
            hyper::StatusCode::FORBIDDEN,
            "a browser request from {origin} must be rejected"
        );
    }
    assert_eq!(
        status_for_origin(rejecting(), None).await,
        hyper::StatusCode::OK
    );

    let default = HttpRequestMiddlewareLayer::new(None, 4_096);
    assert_eq!(
        status_for_origin(default, Some("https://attacker.example")).await,
        hyper::StatusCode::OK,
        "listeners keep accepting browser requests unless configured otherwise"
    );
}

/// Sends `request` through the middleware and returns the body the inner service received.
async fn forwarded_body(request: impl Into<Bytes>) -> Bytes {
    let received = Arc::new(Mutex::new(None));
    let recorded = received.clone();
    let service = tower::service_fn(move |request: HttpRequest| {
        let recorded = recorded.clone();
        async move {
            let body = request.into_body().collect().await?.to_bytes();
            *recorded
                .lock()
                .expect("no test thread panics while holding the lock") = Some(body);
            Ok::<_, BoxError>(HttpResponse::new(HttpBody::from("null")))
        }
    });
    // Match the server's limit of twice the maximum block size plus its JSON wrapper.
    let mut middleware = HttpRequestMiddleware::new(service, None, 4_001_024);
    let request = HttpRequest::builder()
        .method("POST")
        .header("content-type", "application/json")
        .body(HttpBody::from(request.into()))
        .expect("valid request");
    middleware
        .call(request)
        .await
        .expect("the inner service answers every request");
    let received = received
        .lock()
        .expect("no test thread panics while holding the lock")
        .take();
    received.expect("the middleware forwards the request to the inner service")
}

/// The middleware passes every body on as sent; the server maps JSON-RPC versions as it parses.
#[tokio::test]
async fn middleware_forwards_bodies_unchanged() {
    for request in [
        r#"{"id": 3, "method": "getinfo", "jsonrpc": "2.0", "params": []}"#,
        r#"{"jsonrpc":"1.0","method":"getinfo","params":[],"id":7}"#,
        r#"{"method":"submitblock","params":["00ff"],"id":"miner"}"#,
        "not json",
    ] {
        assert_eq!(forwarded_body(request).await, request.as_bytes());
    }
}

/// Describes a parsed body, so tests can compare two parses.
fn describe(body: &Body<'_>) -> String {
    match body {
        Body::Call(request) => format!("{request:?}"),
        Body::Notification(notification) => format!("{notification:?}"),
        Body::Error(response) => format!("{:?}", response.as_json()),
        Body::Batch(entries) => format!("batch of {}", entries.len()),
    }
}

/// Returns the converted body and version, failing if `request` is parsed as sent.
fn converted(request: &str) -> (JsonRpcVersion, Vec<u8>) {
    match request_to_json_rpc_2(request.as_bytes()) {
        JsonRpc2Request::Parsed { .. } => panic!("{request} should be converted"),
        JsonRpc2Request::Converted { version, body } => (version, body.into_owned()),
    }
}

/// Every call parsed as sent is the call, and version, that conversion gives the server.
///
/// This covers the field orders, versions, IDs, methods, and parameters that decide whether a
/// call can be parsed as sent, and those that make the server read it as a notification.
#[test]
fn calls_parsed_as_sent_match_their_conversion() {
    let versions = [
        Some(r#""2.0""#),
        Some(r#""2\u002e0""#),
        Some(r#""1.0""#),
        Some(r#""1.1""#),
        None,
        Some("null"),
        Some("2"),
    ];
    let ids = [
        None,
        Some("0"),
        Some("1"),
        Some("18446744073709551615"),
        Some("18446744073709551616"),
        Some("-1"),
        Some("1.5"),
        Some("1e2"),
        Some("1e400"),
        Some("-1e400"),
        Some(r#""x""#),
        Some(r#""\u0041""#),
        Some(r#""""#),
        Some("null"),
        Some("true"),
        Some("[]"),
    ];
    let methods = [r#""getinfo""#, r#""get\u0069nfo""#, "1"];
    let params = [
        None,
        Some("null"),
        Some("[]"),
        Some("[ ]"),
        Some(r#""x""#),
        Some("{}"),
        Some(r#"{"a":1}"#),
        Some("[1]"),
        Some("[0,0]"),
        Some("[1e2]"),
        Some(r#"["00ff"]"#),
        Some(r#"["a\"b"]"#),
        Some(r#"["a","b"]"#),
        Some(r#"["00ff",{"workid":"ab"}]"#),
        Some(r#"["00ff", {"workid":"ab"}]"#),
        Some(r#"["00ff",{"workid": "ab"}]"#),
        Some(r#"["00ff",{"workid":"a","workid":"b"}]"#),
        Some(r#"["00ff",{"workid":"\u0041"}]"#),
        Some(r#"["00ff",{"workid":"ab"} ]"#),
    ];

    let mut parsed = std::collections::BTreeMap::<String, usize>::new();
    for version in versions {
        for id in ids {
            for method in methods {
                for param in params {
                    for extra in [false, true] {
                        let mut fields = vec![format!(r#""method":{method}"#)];
                        fields.extend(version.map(|version| format!(r#""jsonrpc":{version}"#)));
                        fields.extend(id.map(|id| format!(r#""id":{id}"#)));
                        fields.extend(param.map(|params| format!(r#""params":{params}"#)));
                        if extra {
                            fields.push(r#""extra":0"#.to_string());
                        }
                        // Try every field order by rotating, and the reverse of each rotation.
                        for rotation in 0..fields.len() {
                            for reverse in [false, true] {
                                let mut fields = fields.clone();
                                fields.rotate_left(rotation);
                                if reverse {
                                    fields.reverse();
                                }
                                let request = format!("{{{}}}", fields.join(","));

                                let JsonRpc2Request::Parsed { version, body } =
                                    request_to_json_rpc_2(request.as_bytes())
                                else {
                                    continue;
                                };
                                let (converted_version, converted) =
                                    convert_to_json_rpc_2(request.as_bytes());
                                assert_eq!(version, converted_version, "{request}");
                                assert_eq!(
                                    describe(&body),
                                    describe(&Body::parse(&converted, true, 1)),
                                    "{request}",
                                );
                                let kind = match body {
                                    Body::Call(_) => "call",
                                    Body::Notification(_) => "notification",
                                    _ => panic!("{request} is parsed as neither call"),
                                };
                                *parsed.entry(format!("{version:?} {kind}")).or_default() += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    for expected in [
        "TwoPointZero call",
        #[cfg(not(feature = "ycash"))]
        "TwoPointZero notification",
        "Lightwalletd call",
        #[cfg(not(feature = "ycash"))]
        "Lightwalletd notification",
        "Bitcoind call",
        #[cfg(not(feature = "ycash"))]
        "Bitcoind notification",
    ] {
        assert!(parsed.contains_key(expected), "no {expected}: {parsed:?}");
    }
    // Ycash: ycashd answers every request, one without an ID too, so none is a notification.
    #[cfg(feature = "ycash")]
    for unexpected in [
        "TwoPointZero notification",
        "Lightwalletd notification",
        "Bitcoind notification",
    ] {
        assert!(!parsed.contains_key(unexpected), "{unexpected}: {parsed:?}");
    }
}

/// Legacy requests with unrepresentable numeric IDs retain their parse-error responses.
///
/// Ycash: ycashd answers them with their ID as sent (`wire::legacy_overflow_ids_return_parse_errors`).
#[cfg(not(feature = "ycash"))]
#[test]
fn legacy_overflow_ids_keep_parse_errors() {
    for version in ["", r#""jsonrpc":"1.0","#] {
        for id in ["1e400", "-1e400"] {
            for params in ["[]", r#"["00ff",{"workid":"ab"}]"#] {
                let request =
                    format!(r#"{{{version}"method":"submitblock","id":{id},"params":{params}}}"#);
                let (version, body) = converted(&request);
                assert_eq!(version, JsonRpcVersion::Unknown, "{request}");
                let Body::Error(response) = Body::parse(&body, true, 1) else {
                    panic!("{request} must return an error, not become a notification");
                };
                assert_eq!(
                    response_from_json_rpc_2(version, response.into_json()),
                    r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}"#,
                    "{request}",
                );
            }
        }
    }
}

/// A block's hex in `submitblock` is parsed in place, without copying or re-encoding the body,
/// with or without a work ID, and from JSON-RPC 2.0, 1.0, and bitcoind-style clients.
#[test]
fn submitblock_hex_is_parsed_in_place() {
    let block = "00".repeat(2_000_000);
    for (fields, expected_version) in [
        (r#""jsonrpc": "2.0""#, JsonRpcVersion::TwoPointZero),
        (r#""jsonrpc":"1.0""#, JsonRpcVersion::Lightwalletd),
        (r#""x":0"#, JsonRpcVersion::Bitcoind),
    ] {
        for work_id in ["", r#",{"workid":"3f9a"}"#] {
            // A bitcoind-style call has no `jsonrpc` field, or any other.
            let fields = fields.replace(r#""x":0"#, "");
            let separator = if fields.is_empty() { "" } else { ", " };
            let request = format!(
                r#"{{"id": 3, "method": "submitblock"{separator}{fields}, "params": ["{block}"{work_id}]}}"#
            );

            let JsonRpc2Request::Parsed {
                version,
                body: Body::Call(call),
            } = request_to_json_rpc_2(request.as_bytes())
            else {
                panic!("a submitblock call with {fields:?} and {work_id:?} is parsed as sent");
            };
            assert_eq!(version, expected_version);
            let params = call.params.expect("the call has parameters");
            let params = params.get().as_bytes().as_ptr_range();
            let body = request.as_bytes().as_ptr_range();
            assert!(body.start <= params.start && params.end <= body.end);
            assert_eq!(call.method, "submitblock");
        }
    }
}

/// A plain call's response goes back exactly as the server sent it.
#[test]
fn json_rpc_2_responses_are_unchanged() {
    let response = r#"{"jsonrpc":"2.0","id":3,"result":null}"#;
    let json = serde_json::value::RawValue::from_string(response.to_string())
        .expect("the response is JSON");
    assert_eq!(
        response_from_json_rpc_2(JsonRpcVersion::TwoPointZero, json),
        response
    );
}

/// A successful response goes back to older clients with the ID and result bytes the server
/// wrote, whatever the ID and result contain.
#[test]
fn result_responses_keep_their_id_and_result_bytes_for_older_clients() {
    for (id, result) in [
        ("3", "null"),
        ("null", r#"{"transactions":[{"data":"00ff"}],"height":1}"#),
        (r#""a,\"result\":b\\""#, r#"[1,"}",{"error":null}]"#),
        (r#""""#, r#"",\"result\":""#),
    ] {
        let response = format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#);
        let mapped = |version| {
            let json = serde_json::value::RawValue::from_string(response.clone())
                .expect("the response is JSON");
            response_from_json_rpc_2(version, json)
        };

        assert_eq!(
            mapped(JsonRpcVersion::Bitcoind),
            format!(r#"{{"id":{id},"result":{result},"error":null}}"#)
        );
        assert_eq!(
            mapped(JsonRpcVersion::Lightwalletd),
            format!(r#"{{"jsonrpc":"1.0","id":{id},"result":{result},"error":null}}"#)
        );
    }
}

/// A near-limit numeric array with a noncanonical final number keeps the conversion behavior.
#[test]
fn large_numeric_array_is_normalized() {
    let numbers = "0,".repeat(1_999_999);
    let request = format!(
        r#"{{"id": 1, "method": "submitblock", "jsonrpc": "2.0", "params": [{numbers}1e2]}}"#
    );
    let expected =
        format!(r#"{{"jsonrpc":"2.0","method":"submitblock","params":[{numbers}100.0],"id":1}}"#);

    assert_eq!(
        converted(&request),
        (JsonRpcVersion::TwoPointZero, expected.into_bytes())
    );
}

/// JSON-RPC 2.0 calls that the server would read differently from their re-encoded form are
/// still re-encoded before the server parses them.
#[test]
fn json_rpc_2_calls_the_server_reads_differently_are_still_re_encoded() {
    for (request, forwarded) in [
        (
            r#"{"id": 1, "method": "getinfo", "jsonrpc": "2.0", "params": [0, 0]}"#,
            r#"{"jsonrpc":"2.0","method":"getinfo","params":[0,0],"id":1}"#,
        ),
        (
            r#"{"id": 1, "method": "submitblock", "jsonrpc": "2.0", "params": ["00", {"workid": "a"}]}"#,
            r#"{"jsonrpc":"2.0","method":"submitblock","params":["00",{"workid":"a"}],"id":1}"#,
        ),
        (
            r#"{"jsonrpc":"2.0","method":"getinfo","params":[ ],"id":1}"#,
            r#"{"jsonrpc":"2.0","method":"getinfo","params":[],"id":1}"#,
        ),
        // Ycash: the `null` ID is kept, as ycashd answers with it.
        (
            r#"{"jsonrpc":"2.0","method":"getinfo","params":[],"id":null}"#,
            if cfg!(feature = "ycash") {
                r#"{"jsonrpc":"2.0","method":"getinfo","params":[],"id":null}"#
            } else {
                r#"{"jsonrpc":"2.0","method":"getinfo","params":[]}"#
            },
        ),
        (
            r#"{"jsonrpc":"2.0","method":"getinfo","params":["\u0041"],"id":1}"#,
            r#"{"jsonrpc":"2.0","method":"getinfo","params":["A"],"id":1}"#,
        ),
        (
            r#"{"jsonrpc":"2.0","method":"getinfo","params":[1e2],"id":1}"#,
            r#"{"jsonrpc":"2.0","method":"getinfo","params":[100.0],"id":1}"#,
        ),
        (
            r#"{"jsonrpc":"2.0","method":"getinfo","params":[],"id":1,"extra":0}"#,
            r#"{"jsonrpc":"2.0","method":"getinfo","params":[],"id":1}"#,
        ),
        (
            r#" {"jsonrpc":"2.0","method":"getinfo","params":[],"id":1}"#,
            r#"{"jsonrpc":"2.0","method":"getinfo","params":[],"id":1}"#,
        ),
        (
            r#"{"jsonrpc":"2.0","method":"getinfo","params":{"a":1,"a":2},"id":1}"#,
            r#"{"jsonrpc":"2.0","method":"getinfo","params":{"a":2},"id":1}"#,
        ),
    ] {
        assert_eq!(
            converted(request),
            (JsonRpcVersion::TwoPointZero, forwarded.as_bytes().to_vec()),
            "{request} should reach the server as {forwarded}"
        );
    }
}

/// A body that isn't a call from a known version reaches the server unchanged.
#[test]
fn unknown_bodies_are_unchanged() {
    for request in [
        "not json",
        "[]",
        r#"[{"jsonrpc":"2.0","method":"getinfo","id":1}]"#,
        r#"{"jsonrpc":"1.1","method":"getinfo","params":[],"id":1}"#,
        // Ycash: a bitcoind-style request without an ID is a call (`ycash_requests_without_an_id_are_answered`).
        #[cfg(not(feature = "ycash"))]
        r#"{"method":"getinfo","params":[]}"#,
    ] {
        assert_eq!(
            converted(request),
            (JsonRpcVersion::Unknown, request.as_bytes().to_vec())
        );
    }
}

/// Maps `response` to `version`, and parses it.
fn response_in_version(version: JsonRpcVersion, response: &str) -> serde_json::Value {
    let json = serde_json::value::RawValue::from_string(response.to_string())
        .expect("the response is JSON");
    serde_json::from_str(&response_from_json_rpc_2(version, json))
        .expect("the mapped response is JSON")
}

/// A bitcoind-style request without a `jsonrpc` field reaches the server as JSON-RPC 2.0 with
/// the same method, parameters and ID, and the response goes back without a `jsonrpc` field.
#[test]
fn bitcoind_request_is_rewritten_to_json_rpc_2() {
    let request = r#"{"method":"submitblock","params":["00ff"],"id":"miner"}"#;
    let (version, received) = convert_to_json_rpc_2(request.as_bytes());

    assert_eq!(version, JsonRpcVersion::Bitcoind);
    assert!(matches!(
        request_to_json_rpc_2(request.as_bytes()),
        JsonRpc2Request::Parsed {
            version: JsonRpcVersion::Bitcoind,
            ..
        }
    ));
    let received: serde_json::Value =
        serde_json::from_slice(&received).expect("the rewritten request is JSON");
    assert_eq!(
        received,
        serde_json::json!({"jsonrpc": "2.0", "method": "submitblock", "params": ["00ff"], "id": "miner"})
    );
    assert_eq!(
        response_in_version(version, r#"{"jsonrpc":"2.0","id":"miner","result":null}"#),
        serde_json::json!({"id": "miner", "result": null, "error": null})
    );
}

/// A lightwalletd-style `"jsonrpc": "1.0"` request reaches the server as JSON-RPC 2.0, and the
/// response goes back labelled 1.0.
#[test]
fn lightwalletd_request_is_rewritten_to_json_rpc_2() {
    let request = r#"{"jsonrpc":"1.0","method":"getinfo","params":[],"id":7}"#;
    let (version, received) = convert_to_json_rpc_2(request.as_bytes());

    assert_eq!(version, JsonRpcVersion::Lightwalletd);
    assert!(matches!(
        request_to_json_rpc_2(request.as_bytes()),
        JsonRpc2Request::Parsed {
            version: JsonRpcVersion::Lightwalletd,
            ..
        }
    ));
    let received: serde_json::Value =
        serde_json::from_slice(&received).expect("the rewritten request is JSON");
    assert_eq!(
        received,
        serde_json::json!({"jsonrpc": "2.0", "method": "getinfo", "params": [], "id": 7})
    );
    assert_eq!(
        response_in_version(
            version,
            r#"{"jsonrpc":"2.0","id":7,"result":{"version":1}}"#
        ),
        serde_json::json!({"jsonrpc": "1.0", "id": 7, "result": {"version": 1}, "error": null})
    );
}
