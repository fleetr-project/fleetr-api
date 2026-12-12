//! HTTPS transport for [`Api`] with mutual TLS (hyper + rustls).
//!
//! This is the I/O shell around the sans-IO [`Api`]. Every client must present a certificate
//! issued by the fleetr built-in CA (see `fleetr_pki::server_config`); the certificate's
//! subject common name becomes the audit actor of the client's writes.
//!
//! Routes (JSON bodies; `Kind` is `Node`, `Pod` or `Deployment`):
//! - `POST /v1/{Kind}` create, `PUT /v1/{Kind}/{name}` update,
//!   `DELETE /v1/{Kind}/{name}[?rv=N]` delete. Header `x-fleetr-reason` is the audit reason.
//! - `GET /v1/{Kind}/{name}` get, `GET /v1/{Kind}` list as `{"items":[..],"revision":N}`;
//!   both take `?rev=N` or `?time=MS` (ms since the Unix epoch) for time travel.
//! - `GET /v1/watch?from=N[&kind=Kind]` streams one JSON [`WatchLine`] per line.
//! - `POST /v1/audit` with an [`AuditFilter`] body returns `[AuditEntry]`.
//!
//! Errors carry a JSON [`ClientError`] body.

use crate::api::{Api, Audit, Error, Event, Resource, Watch};
use crate::types::{Deployment, Kind, Node, Pod};
use bytes::Bytes;
use fleetr_store::{AuditOp, AuditQuery, Revision};
use http_body::{Body, Frame};
use http_body_util::{combinators::BoxBody, BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ServerConfig};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::SystemTime;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const REASON_HEADER: &str = "x-fleetr-reason";
/// Largest accepted request body.
const MAX_BODY: usize = 4 << 20;

/// Every failure a client can see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientError {
    /// The Api refused the operation.
    Api(Error),
    /// The request was malformed (unknown route, bad JSON, bad parameter).
    BadRequest(String),
    /// Connection, TLS or protocol failure (never sent by the server).
    Transport(String),
}

/// One line of a watch stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchLine {
    Event(Event),
    /// The watch ended, e.g. `TooOld` after a compaction: re-list and watch again.
    Error(ClientError),
}

/// Audit query; every set condition must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFilter {
    /// Object key prefix, e.g. `Pod/` or `Pod/web`.
    pub prefix: String,
    pub actor: Option<String>,
    pub from_rev: Option<Revision>,
    pub to_rev: Option<Revision>,
}

/// One audit record as sent over the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub revision: Revision,
    pub key: String,
    pub delete: bool,
    pub actor: String,
    pub reason: Option<String>,
    pub time_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct List<T> {
    items: Vec<T>,
    revision: Revision,
}

#[derive(Serialize, Deserialize)]
struct Deleted {
    revision: Revision,
}

/// Which state a read targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    Latest,
    Revision(Revision),
    /// Wall-clock ms since the Unix epoch.
    TimeMs(u64),
}

/// Shared server state: the Api plus a revision signal that wakes watch streams.
pub struct Server {
    api: Mutex<Api>,
    rev: watch::Sender<Revision>,
}

type Resp = Response<BoxBody<Bytes, Infallible>>;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn json_resp<T: Serialize>(status: StatusCode, v: &T) -> Resp {
    let body = serde_json::to_vec(v).expect("wire types always serialize");
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)).boxed())
        .expect("static response parts are valid")
}

fn status_of(e: &ClientError) -> StatusCode {
    match e {
        ClientError::Api(e) => match e {
            Error::NotFound => StatusCode::NOT_FOUND,
            Error::AlreadyExists | Error::Conflict { .. } => StatusCode::CONFLICT,
            Error::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Error::MissingActor => StatusCode::UNAUTHORIZED,
            Error::TooOld { .. } => StatusCode::GONE,
            Error::FutureRevision { .. } => StatusCode::BAD_REQUEST,
            Error::Corrupt(_) => StatusCode::INTERNAL_SERVER_ERROR,
        },
        ClientError::BadRequest(_) => StatusCode::BAD_REQUEST,
        ClientError::Transport(_) => StatusCode::BAD_GATEWAY,
    }
}

fn bad(msg: impl Into<String>) -> ClientError {
    ClientError::BadRequest(msg.into())
}

/// The subject common name of the client's leaf certificate ("" if there is none).
fn peer_actor(conn: &rustls::ServerConnection) -> String {
    let Some(cert) = conn.peer_certificates().and_then(|c| c.first()) else {
        return String::new();
    };
    x509_parser::parse_x509_certificate(cert)
        .ok()
        .and_then(|(_, c)| {
            c.subject()
                .iter_common_name()
                .next()
                .and_then(|cn| cn.as_str().ok().map(str::to_string))
        })
        .unwrap_or_default()
}

fn query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

fn num_param(query: &str, name: &str) -> Result<Option<u64>, ClientError> {
    query_param(query, name)
        .map(|v| v.parse().map_err(|_| bad(format!("bad {name}: {v}"))))
        .transpose()
}

fn parse_kind(s: &str) -> Result<Kind, ClientError> {
    serde_json::from_value(serde_json::Value::String(s.to_string()))
        .map_err(|_| bad(format!("unknown kind: {s}")))
}

/// Runs `$f::<T>($args)` with `T` the resource type of `$kind`.
macro_rules! by_kind {
    ($kind:expr, $f:ident($($arg:expr),*)) => {
        match $kind {
            Kind::Node => $f::<Node>($($arg),*),
            Kind::Pod => $f::<Pod>($($arg),*),
            Kind::Deployment => $f::<Deployment>($($arg),*),
        }
    };
}

/// A parsed request, ready to run against the Api.
struct Call<'a> {
    method: &'a Method,
    name: Option<&'a str>,
    query: &'a str,
    body: &'a [u8],
    audit: Audit,
}

fn js<T: Serialize>(v: &T) -> serde_json::Value {
    serde_json::to_value(v).expect("wire types always serialize")
}

fn read_rev(api: &Api, query: &str) -> Result<Option<Revision>, ClientError> {
    match (num_param(query, "rev")?, num_param(query, "time")?) {
        (Some(_), Some(_)) => Err(bad("give rev or time, not both")),
        (Some(r), None) => Ok(Some(r)),
        (None, Some(t)) => Ok(Some(api.revision_at_time(t).map_err(ClientError::Api)?)),
        (None, None) => Ok(None),
    }
}

fn parse_obj<T: Resource>(body: &[u8]) -> Result<T, ClientError> {
    let s = std::str::from_utf8(body).map_err(|e| bad(e.to_string()))?;
    crate::types::from_json(s).map_err(|e| bad(e.to_string()))
}

/// Runs an object route on `T`'s kind; returns the response status and JSON body.
fn object_call<T: Resource>(
    server: &Server,
    c: Call,
) -> Result<(StatusCode, serde_json::Value), ClientError> {
    let api_err = ClientError::Api;
    match (c.method.clone(), c.name) {
        (Method::GET, Some(name)) => {
            let api = server.lock();
            let at = read_rev(&api, c.query)?;
            let obj: T = api.get(name, at).map_err(api_err)?;
            Ok((StatusCode::OK, js(&obj)))
        }
        (Method::GET, None) => {
            let api = server.lock();
            let at = read_rev(&api, c.query)?;
            let (items, revision) = api.list::<T>(at).map_err(api_err)?;
            Ok((StatusCode::OK, js(&List { items, revision })))
        }
        (Method::POST, None) => {
            let obj: T = parse_obj(c.body)?;
            let obj = server
                .with_api(|a| {
                    a.set_time(now_ms());
                    a.create(obj, c.audit)
                })
                .map_err(api_err)?;
            Ok((StatusCode::CREATED, js(&obj)))
        }
        (Method::PUT, Some(name)) => {
            let obj: T = parse_obj(c.body)?;
            if obj.meta().name != name {
                return Err(bad("metadata.name differs from the path"));
            }
            let obj = server
                .with_api(|a| {
                    a.set_time(now_ms());
                    a.update(obj, c.audit)
                })
                .map_err(api_err)?;
            Ok((StatusCode::OK, js(&obj)))
        }
        (Method::DELETE, Some(name)) => {
            let expected = num_param(c.query, "rv")?;
            let revision = server
                .with_api(|a| {
                    a.set_time(now_ms());
                    a.delete::<T>(name, expected, c.audit)
                })
                .map_err(api_err)?;
            Ok((StatusCode::OK, js(&Deleted { revision })))
        }
        _ => Err(bad("unsupported method for this path")),
    }
}

/// Body of a watch response: lines pushed by the watch task.
struct ChannelBody(mpsc::Receiver<Bytes>);

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0
            .poll_recv(cx)
            .map(|line| line.map(|b| Ok(Frame::data(b))))
    }
}

fn line(l: &WatchLine) -> Bytes {
    let mut v = serde_json::to_vec(l).expect("wire types always serialize");
    v.push(b'\n');
    Bytes::from(v)
}

impl Server {
    pub fn new(api: Api) -> Arc<Server> {
        let rev = api.current_revision();
        Arc::new(Server {
            api: Mutex::new(api),
            rev: watch::Sender::new(rev),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Api> {
        // A panic while holding the lock leaves the Api consistent (writes are single store
        // applies), so a poisoned lock is still usable.
        self.api.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `f` on the Api and wakes watch streams. Hosts use it for their own writes
    /// (e.g. compaction) so that watchers see them.
    pub fn with_api<R>(&self, f: impl FnOnce(&mut Api) -> R) -> R {
        let mut api = self.lock();
        let r = f(&mut api);
        self.rev.send_replace(api.current_revision());
        r
    }

    /// Accepts mutual-TLS connections on `listener` forever. `tls` must require client
    /// certificates (`fleetr_pki::server_config` does).
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        tls: Arc<ServerConfig>,
    ) -> std::io::Result<()> {
        let acceptor = TlsAcceptor::from(tls);
        loop {
            let (tcp, _) = listener.accept().await?;
            let acceptor = acceptor.clone();
            let server = self.clone();
            tokio::spawn(async move {
                // A failed handshake (missing or foreign certificate) just drops the connection.
                let Ok(stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let actor = peer_actor(stream.get_ref().1);
                let svc = hyper::service::service_fn(move |req| {
                    let (server, actor) = (server.clone(), actor.clone());
                    async move { Ok::<_, Infallible>(server.handle(&actor, req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    }

    async fn handle(self: Arc<Self>, actor: &str, req: Request<Incoming>) -> Resp {
        match self.route(actor, req).await {
            Ok(r) => r,
            Err(e) => json_resp(status_of(&e), &e),
        }
    }

    async fn route(
        self: Arc<Self>,
        actor: &str,
        req: Request<Incoming>,
    ) -> Result<Resp, ClientError> {
        let (parts, body) = req.into_parts();
        let path = parts.uri.path().to_string();
        let query = parts.uri.query().unwrap_or("").to_string();
        let reason = parts
            .headers
            .get(REASON_HEADER)
            .map(|v| String::from_utf8(v.as_bytes().to_vec()))
            .transpose()
            .map_err(|_| bad("reason is not UTF-8"))?;
        let body = Limited::new(body, MAX_BODY)
            .collect()
            .await
            .map_err(|e| bad(format!("reading body: {e}")))?
            .to_bytes();
        let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (&parts.method, segs.as_slice()) {
            (&Method::GET, ["v1", "watch"]) => self.watch(&query),
            (&Method::POST, ["v1", "audit"]) => {
                let f: AuditFilter =
                    serde_json::from_slice(&body).map_err(|e| bad(e.to_string()))?;
                Ok(json_resp(StatusCode::OK, &self.audit(&f)))
            }
            (method, ["v1", kind, rest @ ..]) if rest.len() <= 1 => {
                let call = Call {
                    method,
                    name: rest.first().copied(),
                    query: &query,
                    body: &body,
                    audit: Audit {
                        actor: actor.to_string(),
                        reason,
                    },
                };
                let (status, v) = by_kind!(parse_kind(kind)?, object_call(&self, call))?;
                Ok(json_resp(status, &v))
            }
            _ => Err(bad(format!("no route: {} {path}", parts.method))),
        }
    }

    fn audit(&self, f: &AuditFilter) -> Vec<AuditEntry> {
        let q = AuditQuery {
            key_prefix: f.prefix.as_bytes().to_vec(),
            actor: f.actor.clone(),
            revisions: f.from_rev.unwrap_or(0)..=f.to_rev.unwrap_or(Revision::MAX),
            ..AuditQuery::default()
        };
        self.lock()
            .audit(&q)
            .into_iter()
            .map(|r| AuditEntry {
                revision: r.revision,
                key: String::from_utf8_lossy(&r.key).into_owned(),
                delete: r.op == AuditOp::Delete,
                actor: r.actor,
                reason: r.reason,
                time_ms: r.time_ms,
            })
            .collect()
    }

    fn watch(self: Arc<Self>, query: &str) -> Result<Resp, ClientError> {
        let from = num_param(query, "from")?.unwrap_or(0);
        let kind = query_param(query, "kind").map(parse_kind).transpose()?;
        let mut w: Watch = self.lock().watch(kind, from).map_err(ClientError::Api)?;
        let (tx, rx) = mpsc::channel(64);
        let mut revs = self.rev.subscribe();
        tokio::spawn(async move {
            loop {
                // Mark the signal seen before polling, so a write after the poll wakes us.
                revs.borrow_and_update();
                let polled = self.lock().poll(&mut w);
                match polled {
                    Ok(events) => {
                        for e in events {
                            if tx.send(line(&WatchLine::Event(e))).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(line(&WatchLine::Error(ClientError::Api(e)))).await;
                        return;
                    }
                }
                tokio::select! {
                    changed = revs.changed() => if changed.is_err() { return },
                    _ = tx.closed() => return,
                }
            }
        });
        Ok(Response::builder()
            .header("content-type", "application/x-ndjson")
            .body(ChannelBody(rx).boxed())
            .expect("static response parts are valid"))
    }
}

/// Mutual-TLS client for a [`Server`].
// shortcut: one TLS connection per request, upgrade to a pooled connection if request
// latency matters.
#[derive(Clone)]
pub struct Client {
    addr: SocketAddr,
    server_name: ServerName<'static>,
    tls: TlsConnector,
}

fn transport(e: impl std::fmt::Display) -> ClientError {
    ClientError::Transport(e.to_string())
}

fn at_query(at: At) -> String {
    match at {
        At::Latest => String::new(),
        At::Revision(r) => format!("?rev={r}"),
        At::TimeMs(t) => format!("?time={t}"),
    }
}

fn kind_name(k: Kind) -> String {
    format!("{k:?}")
}

impl Client {
    /// `server_name` must match the server certificate's identity.
    pub fn new(
        addr: SocketAddr,
        server_name: &str,
        tls: Arc<ClientConfig>,
    ) -> Result<Client, ClientError> {
        Ok(Client {
            addr,
            server_name: ServerName::try_from(server_name.to_string()).map_err(transport)?,
            tls: TlsConnector::from(tls),
        })
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        reason: Option<&str>,
        body: Vec<u8>,
    ) -> Result<Response<Incoming>, ClientError> {
        let tcp = TcpStream::connect(self.addr).await.map_err(transport)?;
        let tls = self
            .tls
            .connect(self.server_name.clone(), tcp)
            .await
            .map_err(transport)?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(transport)?;
        tokio::spawn(conn);
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "fleetr");
        if let Some(r) = reason {
            req = req.header(REASON_HEADER, r.as_bytes());
        }
        let req = req
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| bad(e.to_string()))?;
        let resp = sender.send_request(req).await.map_err(transport)?;
        if resp.status().is_success() {
            return Ok(resp);
        }
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(transport)?
            .to_bytes();
        Err(serde_json::from_slice(&bytes).map_err(transport)?)
    }

    async fn call<R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        reason: Option<&str>,
        body: Vec<u8>,
    ) -> Result<R, ClientError> {
        let resp = self.send(method, path, reason, body).await?;
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(transport)?
            .to_bytes();
        serde_json::from_slice(&bytes).map_err(transport)
    }

    pub async fn create<T: Resource>(
        &self,
        obj: &T,
        reason: Option<&str>,
    ) -> Result<T, ClientError> {
        let path = format!("/v1/{}", kind_name(T::KIND));
        let body = serde_json::to_vec(obj).map_err(|e| bad(e.to_string()))?;
        self.call(Method::POST, &path, reason, body).await
    }

    pub async fn update<T: Resource>(
        &self,
        obj: &T,
        reason: Option<&str>,
    ) -> Result<T, ClientError> {
        let path = format!("/v1/{}/{}", kind_name(T::KIND), obj.meta().name);
        let body = serde_json::to_vec(obj).map_err(|e| bad(e.to_string()))?;
        self.call(Method::PUT, &path, reason, body).await
    }

    /// Deletes `name`, only if still at `expected` when given; returns the delete revision.
    pub async fn delete<T: Resource>(
        &self,
        name: &str,
        expected: Option<Revision>,
        reason: Option<&str>,
    ) -> Result<Revision, ClientError> {
        let rv = expected.map_or(String::new(), |r| format!("?rv={r}"));
        let path = format!("/v1/{}/{name}{rv}", kind_name(T::KIND));
        let d: Deleted = self.call(Method::DELETE, &path, reason, Vec::new()).await?;
        Ok(d.revision)
    }

    pub async fn get<T: Resource>(&self, name: &str, at: At) -> Result<T, ClientError> {
        let path = format!("/v1/{}/{name}{}", kind_name(T::KIND), at_query(at));
        self.call(Method::GET, &path, None, Vec::new()).await
    }

    /// All objects of `T`'s kind plus the revision they were read at.
    pub async fn list<T: Resource>(&self, at: At) -> Result<(Vec<T>, Revision), ClientError> {
        let path = format!("/v1/{}{}", kind_name(T::KIND), at_query(at));
        let l: List<T> = self.call(Method::GET, &path, None, Vec::new()).await?;
        Ok((l.items, l.revision))
    }

    pub async fn audit(&self, f: &AuditFilter) -> Result<Vec<AuditEntry>, ClientError> {
        let body = serde_json::to_vec(f).map_err(|e| bad(e.to_string()))?;
        self.call(Method::POST, "/v1/audit", None, body).await
    }

    /// Streams every write after `from` (of `kind`, or all kinds). To resume after a
    /// disconnect, watch again from [`WatchStream::last`].
    pub async fn watch(
        &self,
        kind: Option<Kind>,
        from: Revision,
    ) -> Result<WatchStream, ClientError> {
        let k = kind.map_or(String::new(), |k| format!("&kind={}", kind_name(k)));
        let resp = self
            .send(
                Method::GET,
                &format!("/v1/watch?from={from}{k}"),
                None,
                Vec::new(),
            )
            .await?;
        Ok(WatchStream {
            body: resp.into_body(),
            buf: Vec::new(),
            last: from,
        })
    }
}

/// A live watch. Events arrive in revision order.
pub struct WatchStream {
    body: Incoming,
    buf: Vec<u8>,
    /// Revision of the last delivered event (or the start revision).
    pub last: Revision,
}

impl WatchStream {
    /// The next event; `None` when the server closed the stream.
    pub async fn next(&mut self) -> Option<Result<Event, ClientError>> {
        loop {
            if let Some(i) = self.buf.iter().position(|b| *b == b'\n') {
                let l: Vec<u8> = self.buf.drain(..=i).collect();
                return Some(match serde_json::from_slice(&l) {
                    Ok(WatchLine::Event(e)) => {
                        self.last = e.rev;
                        Ok(e)
                    }
                    Ok(WatchLine::Error(e)) => Err(e),
                    Err(e) => Err(transport(e)),
                });
            }
            match self.body.frame().await? {
                Ok(f) => {
                    if let Ok(d) = f.into_data() {
                        self.buf.extend_from_slice(&d);
                    }
                }
                Err(e) => return Some(Err(transport(e))),
            }
        }
    }
}
