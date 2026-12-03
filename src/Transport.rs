// 提供 HTTP 入口，在读取正文前完成认证及本地 socket 地址校验。
use crate::{Configuration, MCP::Server};
use axum::{
    Router,
    extract::{ConnectInfo, Request, connect_info::Connected},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    serve::IncomingStream,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use std::{error::Error, future::IntoFuture, net::SocketAddr};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
struct LocalAddress(Result<SocketAddr, String>);

impl Connected<IncomingStream<'_, TcpListener>> for LocalAddress {
    fn connect_info(stream: IncomingStream<'_, TcpListener>) -> Self {
        Self(stream.io().local_addr().map_err(|error| error.to_string()))
    }
}

fn Header(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    Some(value)
}

fn Reject(status: StatusCode, message: &'static str) -> Response {
    let mut response = (status, message).into_response();
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

async fn Authenticate(
    ConnectInfo(localAddress): ConnectInfo<LocalAddress>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let authorized = Header(headers, header::AUTHORIZATION)
        .and_then(|value| value.split_once(' '))
        .is_some_and(|(scheme, token)| {
            scheme.eq_ignore_ascii_case("bearer")
                && bool::from(
                    token
                        .trim()
                        .as_bytes()
                        .ct_eq(Configuration::BearerToken.as_bytes()),
                )
        });
    if !authorized {
        let mut response = Reject(StatusCode::UNAUTHORIZED, "Missing or invalid Bearer Token");
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"FridaMCP\""),
        );
        return response;
    }
    let local = match localAddress.0 {
        Ok(address) => address,
        Err(error) => {
            eprintln!("Cannot read local socket address: {error}");
            return Reject(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Cannot validate local socket address",
            );
        }
    };
    let Some(host) = Header(headers, header::HOST).map(str::to_ascii_lowercase) else {
        return Reject(StatusCode::MISDIRECTED_REQUEST, "Invalid Host header");
    };
    let port = local.port();
    let bareAddress = match local.ip() {
        std::net::IpAddr::V4(address) => address.to_string(),
        std::net::IpAddr::V6(address) => format!("[{address}]"),
    };
    let validHost = host == local.to_string()
        || host == format!("localhost:{port}")
        || host == format!("127.0.0.1:{port}")
        || (port == 80 && (host == bareAddress || host == "localhost" || host == "127.0.0.1"));
    if !validHost {
        return Reject(StatusCode::MISDIRECTED_REQUEST, "Invalid Host header");
    }
    if headers.contains_key(header::ORIGIN)
        && !Header(headers, header::ORIGIN)
            .is_some_and(|origin| origin.eq_ignore_ascii_case(&format!("http://{host}")))
    {
        return Reject(StatusCode::FORBIDDEN, "Invalid Origin header");
    }
    if request.uri().path() != "/mcp" {
        return Reject(StatusCode::NOT_FOUND, "Not found");
    }
    if request.method() != Method::POST {
        let mut response = Reject(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return response;
    }
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub async fn RunHTTP(server: Server, host: String, port: u16) -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind((host.as_str(), port)).await?;
    let address = listener.local_addr()?;
    let shutdown = CancellationToken::new();
    // Host 与 Origin 由上面的中间件根据每条连接的本地地址校验。
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .disable_allowed_hosts()
        .disable_allowed_origins()
        .with_cancellation_token(shutdown.child_token());
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        LocalSessionManager::default().into(),
        config,
    );
    let router = Router::new()
        .route_service("/mcp", service)
        .layer(middleware::from_fn(Authenticate));
    eprintln!("FridaMcp listening on http://{address}/mcp");
    eprintln!("Bearer Token: {}", Configuration::BearerToken);
    let serving = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<LocalAddress>(),
    )
    .with_graceful_shutdown(shutdown.clone().cancelled_owned())
    .into_future();
    tokio::pin!(serving);
    tokio::select! {
        result = &mut serving => {
            shutdown.cancel();
            result?;
        }
        signal = tokio::signal::ctrl_c() => {
            shutdown.cancel();
            signal?;
            serving.await?;
        }
    }
    Ok(())
}
