use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::Stream;
use hiddify_service_ctl::is_port_in_use;
use sing::CancelToken;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;
use tonic::codec::CompressionEncoding;
use tonic::transport::Server;
use tonic::transport::server::{Connected, TcpConnectInfo};
use tonic::{Request, Response, Status, Streaming};
use tower::{Layer, Service};

use crate::app_control::APP_CONTROL_TIMEOUT;
use crate::proto::adminbgservice::hiddify_admin_bg_server::HiddifyAdminBgServer;
use crate::proto::hcommon::{Empty, Response as HResponse, ResponseCode};
use crate::proto::hcore::core_server::{Core, CoreServer};
use crate::proto::hcore::{
    AdminBgServiceDecision, AppControlRequest, AppControlResponse, ChangeHiddifySettingsRequest,
    CloseConnectionRequest, CloseRequest, ConfigEncryptRequest, ConfigEncryptResponse,
    ConfigInspectRequest, ConfigInspectResponse, ConnectionList, ConnectionsRequest,
    CoreInfoResponse, CrashReportList, DeepSearchRequest, DownloadFileProgress,
    DownloadFileRequest, EncodifyDecodeRequest, EncodifyDecodeResponse, EncodifyEncodeRequest,
    EncodifyEncodeResponse, EnsureAdminBgServiceEvent, EnsureAdminBgServiceRequest,
    ExportDiagnosticsRequest, ExportDiagnosticsResponse, FetchUrlRequest, FetchUrlResponse,
    FilternetReportEvent, FilternetReportRequest, GenerateWarpConfigRequest, IsAdminResponse,
    LanipResponse, LogLevel, LogMessage, LogRequest, LogType, NeedAdminBgServiceRequest,
    NeedAdminBgServiceResponse, NetworkCheckReport, OutboundGroupList, ParseRequest, ParseResponse,
    RouteTestRequest, RouteTestResponse, SelectOutboundRequest, ServiceCheckReport,
    ServiceCheckRequest, SetSystemProxyEnabledRequest, SetupMode, SetupRequest, SpeedTestRequest,
    StartRequest, SystemInfo, SystemProxyStatus, UrlTestRequest, WarpAccount,
    WarpGenerationResponse, WarpWireguardConfig,
};
use crate::proto::hello::hello_server::{Hello, HelloServer};
use crate::proto::hello::{HelloRequest, HelloResponse};
use crate::speedtest::SpeedDirection;
use crate::state::CoreManager;
use crate::tunnel::AdminBgGrpcService;

pub const SECRET_HEADER: &str = "x-hiddify-secret";

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

pub struct MtlsStream(pub tokio_rustls::server::TlsStream<TcpStream>);

impl Connected for MtlsStream {
    type ConnectInfo = TcpConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.0.get_ref().0.connect_info()
    }
}

impl AsyncRead for MtlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for MtlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[derive(Clone)]
pub struct TunnelAuthLayer {
    pub secret: Arc<String>,
    pub allow_admin_bg: bool,
}

#[derive(Clone)]
pub struct TunnelAuthService<S> {
    inner: S,
    secret: Arc<String>,
    allow_admin_bg: bool,
}

impl<S> Layer<S> for TunnelAuthLayer {
    type Service = TunnelAuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TunnelAuthService {
            inner,
            secret: Arc::clone(&self.secret),
            allow_admin_bg: self.allow_admin_bg,
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn allow_core_method(path: &str) -> bool {
    matches!(
        path,
        "/hello.Hello/SayHello"
            | "/hcore.Core/CoreInfoListener"
            | "/hcore.Core/OutboundsInfo"
            | "/hcore.Core/MainOutboundsInfo"
            | "/hcore.Core/GetSystemInfo"
            | "/hcore.Core/GetSystemInfoStream"
            | "/hcore.Core/LogListener"
            | "/hcore.Core/SelectOutbound"
            | "/hcore.Core/UrlTest"
            | "/hcore.Core/UrlTestActive"
            | "/hcore.Core/UploadTest"
            | "/hcore.Core/DownloadTest"
            | "/hcore.Core/ClearSpeedTests"
            | "/hcore.Core/ExportDiagnostics"
            | "/hcore.Core/StartDeepSearch"
            | "/hcore.Core/CheckServices"
            | "/hcore.Core/ClearUsedMarks"
            | "/hcore.Core/ConnectionsListener"
            | "/hcore.Core/CloseConnection"
            | "/hcore.Core/TestRoute"
    )
}

pub fn allow_admin_bg_method(path: &str) -> bool {
    matches!(
        path,
        "/adminbgservice.HiddifyAdminBG/Start"
            | "/adminbgservice.HiddifyAdminBG/Reload"
            | "/adminbgservice.HiddifyAdminBG/Restart"
            | "/adminbgservice.HiddifyAdminBG/Stop"
            | "/adminbgservice.HiddifyAdminBG/Status"
            | "/adminbgservice.HiddifyAdminBG/Exit"
    ) || allow_core_method(path)
}

impl<S, ReqBody> Service<http::Request<ReqBody>> for TunnelAuthService<S>
where
    S: Service<
            http::Request<ReqBody>,
            Response = http::Response<tonic::body::BoxBody>,
        > + Clone
        + Send
        + 'static,
    S::Error: Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = http::Response<tonic::body::BoxBody>;
    type Error = S::Error;
    type Future =
        Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<ReqBody>) -> Self::Future {
        if !self.secret.is_empty() {
            let mut vals = req.headers().get_all(SECRET_HEADER).iter();
            let first = vals.next();
            let extra = vals.next();
            let authed = match (first, extra) {
                (Some(val), None) => constant_time_eq(val.as_bytes(), self.secret.as_bytes()),
                _ => false,
            };
            if !authed {
                let resp = Status::unauthenticated("invalid tunnel credentials").into_http();
                return Box::pin(async move { Ok(resp) });
            }

            let path = req.uri().path();
            let allowed = if self.allow_admin_bg {
                allow_admin_bg_method(path)
            } else {
                allow_core_method(path)
            };
            if !allowed {
                let resp = Status::permission_denied(
                    "method not allowed on the tunnel control service",
                )
                .into_http();
                return Box::pin(async move { Ok(resp) });
            }
        }

        let fut = self.inner.call(req);
        Box::pin(fut)
    }
}

#[derive(Default, Clone)]
pub struct HelloService;

#[tonic::async_trait]
impl Hello for HelloService {
    async fn say_hello(
        &self,
        request: Request<HelloRequest>,
    ) -> Result<Response<HelloResponse>, Status> {
        let name = request.into_inner().name;
        Ok(Response::new(HelloResponse {
            message: format!("Hello, {name}"),
        }))
    }

    type SayHelloStreamStream = BoxStream<HelloResponse>;

    async fn say_hello_stream(
        &self,
        request: Request<Streaming<HelloRequest>>,
    ) -> Result<Response<Self::SayHelloStreamStream>, Status> {
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            while let Ok(Some(req)) = inbound.message().await {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if tx
                    .send(Ok(HelloResponse {
                        message: format!("Hello, {}", req.name),
                    }))
                    .await
                    .is_err()
                {
                    break;
                }
                if tx
                    .send(Ok(HelloResponse {
                        message: format!("Hello again, {}", req.name),
                    }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

#[derive(Clone)]
pub struct CoreGrpcService {
    pub mgr: Arc<CoreManager>,
    pub tunnel_restricted: bool,
}

impl CoreGrpcService {
    pub fn new(mgr: Arc<CoreManager>, tunnel_restricted: bool) -> Self {
        Self {
            mgr,
            tunnel_restricted,
        }
    }

    fn spawn_outbounds_stream(&self, only_main: bool) -> BoxStream<OutboundGroupList> {
        let mgr = Arc::clone(&self.mgr);
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            let mut core_rx = mgr.core_info_tx.subscribe();
            let mut speed_rx = mgr.speed_mgr.subscribe();
            let mut used_rx = mgr.used_marks.subscribe();
            let mut last_sent: Option<OutboundGroupList> = None;

            if let Some(initial) = mgr.snapshot_outbounds(only_main) {
                last_sent = Some(initial.clone());
                if tx.send(Ok(initial)).await.is_err() {
                    return;
                }
            }

            let mut ticker = tokio::time::interval(Duration::from_millis(if only_main {
                1000
            } else {
                1000
            }));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut mon_rx = mgr.box_instance().map(|b| b.monitoring().subscribe());
            let mut sel_rx = mgr
                .box_instance()
                .map(|b| b.monitoring().subscribe_selection());

            loop {
                let triggered = tokio::select! {
                    _ = tx.closed() => break,
                    res = core_rx.recv() => {
                        match res {
                            Ok(_) => {
                                mon_rx = mgr.box_instance().map(|b| b.monitoring().subscribe());
                                sel_rx = mgr.box_instance().map(|b| b.monitoring().subscribe_selection());
                                true
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => true,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    // Selection changes flush immediately with zero debounce (`flushSelectionEvents` parity)
                    sel_closed = async {
                        if let Some(ref mut srx) = sel_rx {
                            matches!(srx.recv().await, Err(broadcast::error::RecvError::Closed))
                        } else {
                            std::future::pending::<bool>().await
                        }
                    } => {
                        if sel_closed {
                            sel_rx = None;
                            false
                        } else {
                            if let Some(ref mut srx) = sel_rx {
                                while srx.try_recv().is_ok() {}
                            }
                            true
                        }
                    }
                    res = speed_rx.recv() => {
                        match res {
                            Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => true,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    res = used_rx.recv() => {
                        match res {
                            Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => true,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    mon_closed = async {
                        if let Some(ref mut mrx) = mon_rx {
                            matches!(mrx.recv().await, Err(broadcast::error::RecvError::Closed))
                        } else {
                            std::future::pending::<bool>().await
                        }
                    } => {
                        if mon_closed {
                            mon_rx = None;
                            false
                        } else {
                            // Coalesce bursts of ping updates over a 150ms window unless a selection event arrives
                            let inner_sel_closed = tokio::select! {
                                _ = tokio::time::sleep(Duration::from_millis(150)) => false,
                                closed = async {
                                    if let Some(ref mut srx) = sel_rx {
                                        matches!(srx.recv().await, Err(broadcast::error::RecvError::Closed))
                                    } else {
                                        std::future::pending::<bool>().await
                                    }
                                } => closed,
                            };
                            if inner_sel_closed {
                                sel_rx = None;
                            } else if let Some(ref mut srx) = sel_rx {
                                while srx.try_recv().is_ok() {}
                            }
                            if let Some(ref mut mrx) = mon_rx {
                                while mrx.try_recv().is_ok() {}
                            }
                            true
                        }
                    }
                    _ = ticker.tick() => true,
                };

                if !triggered {
                    continue;
                }
                let Some(snap) = mgr.snapshot_outbounds(only_main) else {
                    continue;
                };
                if last_sent.as_ref() == Some(&snap) {
                    continue;
                }
                last_sent = Some(snap.clone());
                if tx.send(Ok(snap)).await.is_err() {
                    break;
                }
            }
        });
        Box::pin(ReceiverStream::new(rx))
    }
}

#[tonic::async_trait]
impl Core for CoreGrpcService {
    async fn start(
        &self,
        request: Request<StartRequest>,
    ) -> Result<Response<CoreInfoResponse>, Status> {
        Ok(Response::new(
            self.mgr.queue_start_background(request.into_inner()),
        ))
    }

    type CoreInfoListenerStream = BoxStream<CoreInfoResponse>;

    async fn core_info_listener(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<Self::CoreInfoListenerStream>, Status> {
        let mut sub = self.mgr.core_info_tx.subscribe();
        let initial = self.mgr.last_core_info.read().clone();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            if tx.send(Ok(initial)).await.is_err() {
                return;
            }
            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    res = sub.recv() => {
                        match res {
                            Ok(info) => {
                                if tx.send(Ok(info)).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    type OutboundsInfoStream = BoxStream<OutboundGroupList>;

    async fn outbounds_info(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<Self::OutboundsInfoStream>, Status> {
        Ok(Response::new(self.spawn_outbounds_stream(false)))
    }

    type MainOutboundsInfoStream = BoxStream<OutboundGroupList>;

    async fn main_outbounds_info(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<Self::MainOutboundsInfoStream>, Status> {
        Ok(Response::new(self.spawn_outbounds_stream(true)))
    }

    async fn get_system_info(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<SystemInfo>, Status> {
        Ok(Response::new(self.mgr.read_system_info(None)))
    }

    type GetSystemInfoStreamStream = BoxStream<SystemInfo>;

    async fn get_system_info_stream(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<Self::GetSystemInfoStreamStream>, Status> {
        let mgr = Arc::clone(&self.mgr);
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            let mut prev = mgr.read_system_info(None);
            if tx.send(Ok(prev.clone())).await.is_err() {
                return;
            }
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    _ = ticker.tick() => {
                        let next = mgr.read_system_info(Some(&prev));
                        prev = next.clone();
                        if tx.send(Ok(next)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn setup(&self, request: Request<SetupRequest>) -> Result<Response<HResponse>, Status> {
        let req = request.into_inner();
        match self.mgr.setup(&req, None) {
            Ok(()) => Ok(Response::new(HResponse {
                code: ResponseCode::Ok as i32,
                message: String::new(),
            })),
            Err(e) => Ok(Response::new(HResponse {
                code: ResponseCode::Failed as i32,
                message: e,
            })),
        }
    }

    async fn parse(
        &self,
        request: Request<ParseRequest>,
    ) -> Result<Response<ParseResponse>, Status> {
        let req = request.into_inner();
        match self.mgr.parse_config(&req).await {
            Ok(resp) => Ok(Response::new(resp)),
            Err(err) => Ok(Response::new(ParseResponse {
                response_code: ResponseCode::Failed as i32,
                content: String::new(),
                message: err,
                protection: 0,
                has_password: false,
                need_password: false,
            })),
        }
    }

    async fn change_hiddify_settings(
        &self,
        request: Request<ChangeHiddifySettingsRequest>,
    ) -> Result<Response<CoreInfoResponse>, Status> {
        let req = request.into_inner();
        self.mgr
            .change_hiddify_settings(&req, true)
            .map(Response::new)
            .map_err(Status::invalid_argument)
    }

    async fn start_service(
        &self,
        request: Request<StartRequest>,
    ) -> Result<Response<CoreInfoResponse>, Status> {
        let req = request.into_inner();
        self.mgr
            .start_service_wait(&req)
            .await
            .map(Response::new)
            .map_err(Status::internal)
    }

    async fn stop(&self, _request: Request<Empty>) -> Result<Response<CoreInfoResponse>, Status> {
        Ok(Response::new(self.mgr.queue_stop_background()))
    }

    async fn restart(
        &self,
        request: Request<StartRequest>,
    ) -> Result<Response<CoreInfoResponse>, Status> {
        Ok(Response::new(
            self.mgr.queue_restart_background(request.into_inner()),
        ))
    }

    async fn hot_reload(
        &self,
        request: Request<StartRequest>,
    ) -> Result<Response<CoreInfoResponse>, Status> {
        let req = request.into_inner();
        self.mgr
            .hot_reload(&req)
            .await
            .map(Response::new)
            .map_err(Status::internal)
    }

    async fn select_outbound(
        &self,
        request: Request<SelectOutboundRequest>,
    ) -> Result<Response<HResponse>, Status> {
        let req = request.into_inner();
        match self.mgr.select_outbound(&req) {
            Ok(r) => Ok(Response::new(r)),
            Err(e) => Err(Status::failed_precondition(e)),
        }
    }

    async fn url_test(
        &self,
        request: Request<UrlTestRequest>,
    ) -> Result<Response<HResponse>, Status> {
        let req = request.into_inner();
        self.mgr
            .url_test(&req)
            .await
            .map(Response::new)
            .map_err(Status::failed_precondition)
    }

    async fn url_test_active(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<HResponse>, Status> {
        self.mgr
            .url_test_active()
            .await
            .map(Response::new)
            .map_err(Status::failed_precondition)
    }

    async fn upload_test(
        &self,
        request: Request<SpeedTestRequest>,
    ) -> Result<Response<HResponse>, Status> {
        let req = request.into_inner();
        self.mgr
            .trigger_speed_test(SpeedDirection::Upload, &req)
            .map(Response::new)
            .map_err(Status::failed_precondition)
    }

    async fn download_test(
        &self,
        request: Request<SpeedTestRequest>,
    ) -> Result<Response<HResponse>, Status> {
        let req = request.into_inner();
        self.mgr
            .trigger_speed_test(SpeedDirection::Download, &req)
            .map(Response::new)
            .map_err(Status::failed_precondition)
    }

    async fn clear_speed_tests(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<HResponse>, Status> {
        self.mgr.speed_mgr.clear();
        Ok(Response::new(HResponse {
            code: ResponseCode::Ok as i32,
            message: String::new(),
        }))
    }

    async fn generate_warp_config(
        &self,
        request: Request<GenerateWarpConfigRequest>,
    ) -> Result<Response<WarpGenerationResponse>, Status> {
        let req = request.into_inner();
        let res = tokio::task::spawn_blocking(move || {
            hiddify_warp::generate_warp_info(&req.license_key, &req.account_id, &req.access_token)
        })
        .await
        .map_err(|e| Status::internal(format!("warp worker join failed: {e}")))?
        .map_err(Status::internal)?;
        let (identity, log, cfg) = res;
        Ok(Response::new(WarpGenerationResponse {
            account: Some(WarpAccount {
                account_id: identity.id,
                access_token: identity.token,
            }),
            log,
            config: Some(WarpWireguardConfig {
                private_key: cfg.private_key,
                local_address_ipv4: cfg.local_address_ipv4,
                local_address_ipv6: cfg.local_address_ipv6,
                peer_public_key: cfg.peer_public_key,
                client_id: cfg.client_id,
            }),
        }))
    }

    async fn get_system_proxy_status(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<SystemProxyStatus>, Status> {
        let available = cfg!(any(
            target_os = "macos",
            target_os = "windows",
            target_os = "linux"
        ));
        let enabled = self
            .mgr
            .system_proxy_applied
            .load(std::sync::atomic::Ordering::Acquire);
        Ok(Response::new(SystemProxyStatus { available, enabled }))
    }

    async fn set_system_proxy_enabled(
        &self,
        request: Request<SetSystemProxyEnabledRequest>,
    ) -> Result<Response<HResponse>, Status> {
        let req = request.into_inner();
        match self
            .mgr
            .set_system_proxy_rpc(req.is_enabled, &req.address, req.support_socks)
        {
            Ok(()) => Ok(Response::new(HResponse {
                code: ResponseCode::Ok as i32,
                message: String::new(),
            })),
            Err(msg) => Ok(Response::new(HResponse {
                code: ResponseCode::Failed as i32,
                message: msg,
            })),
        }
    }

    type LogListenerStream = BoxStream<LogMessage>;

    async fn log_listener(
        &self,
        request: Request<LogRequest>,
    ) -> Result<Response<Self::LogListenerStream>, Status> {
        let min_level = request.into_inner().level;
        let mgr = Arc::clone(&self.mgr);
        let mut sub = mgr.log_tx.subscribe();
        let mut max_replayed = 0u64;
        let initial: Vec<LogMessage> = {
            let ring = mgr.log_ring.lock();
            let mut out = Vec::with_capacity(ring.len());
            for (seq, m) in ring.iter() {
                max_replayed = max_replayed.max(*seq);
                if m.level >= min_level {
                    out.push(m.clone());
                }
            }
            out
        };

        let (tx, rx) = mpsc::channel(256);
        tokio::spawn(async move {
            for item in initial {
                if tx.send(Ok(item)).await.is_err() {
                    return;
                }
            }

            let mut pending: Vec<LogMessage> = Vec::with_capacity(256);
            let mut flush_deadline: Option<tokio::time::Instant> = None;

            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    res = sub.recv() => {
                        match res {
                            Ok((seq, msg)) => {
                                if seq <= max_replayed {
                                    continue;
                                }
                                max_replayed = seq;
                                if msg.level < min_level {
                                    continue;
                                }
                                let urgent = msg.level >= LogLevel::Warning as i32;
                                pending.push(msg);
                                if urgent || pending.len() >= 256 {
                                    flush_deadline = None;
                                    for item in pending.drain(..) {
                                        if tx.send(Ok(item)).await.is_err() {
                                            return;
                                        }
                                    }
                                } else if flush_deadline.is_none() {
                                    flush_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(200));
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = async {
                        if let Some(dl) = flush_deadline {
                            tokio::time::sleep_until(dl).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        flush_deadline = None;
                        for item in pending.drain(..) {
                            if tx.send(Ok(item)).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn close(&self, request: Request<CloseRequest>) -> Result<Response<Empty>, Status> {
        // Only tear down the requested gRPC server (v2/hcore/pause.go parity):
        // Android shares one CoreManager between the UI and VPNService, and
        // App.onPause calls Close(GRPC_NORMAL*) while the tunnel stays running.
        let mode = SetupMode::try_from(request.into_inner().mode).unwrap_or(SetupMode::Old);
        let mgr = Arc::clone(&self.mgr);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let key = mode as i32;
            if let Some(tok) = mgr.grpc_servers.lock().remove(&key) {
                tok.cancel();
            }
            mgr.grpc_addresses.lock().remove(&key);
        });
        Ok(Response::new(Empty {}))
    }

    async fn get_lanip(&self, _request: Request<Empty>) -> Result<Response<LanipResponse>, Status> {
        let ip = self.mgr.get_lan_ip();
        Ok(Response::new(LanipResponse {
            ip: if ip.is_empty() {
                "127.0.0.1".to_string()
            } else {
                ip
            },
        }))
    }

    async fn is_admin(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<IsAdminResponse>, Status> {
        Ok(Response::new(IsAdminResponse {
            is_admin: hiddify_service_ctl::is_admin(),
        }))
    }

    async fn need_admin_bg_service(
        &self,
        _request: Request<NeedAdminBgServiceRequest>,
    ) -> Result<Response<NeedAdminBgServiceResponse>, Status> {
        Ok(Response::new(NeedAdminBgServiceResponse {
            decision: AdminBgServiceDecision::AdminBgServiceNo as i32,
            admin_needed_proxies: Vec::new(),
        }))
    }

    type EnsureAdminBgServiceStream = BoxStream<EnsureAdminBgServiceEvent>;

    async fn ensure_admin_bg_service(
        &self,
        _request: Request<EnsureAdminBgServiceRequest>,
    ) -> Result<Response<Self::EnsureAdminBgServiceStream>, Status> {
        Err(Status::unimplemented(
            "EnsureAdminBgService is handled via libhiddify_rust FFI",
        ))
    }

    async fn list_crash_reports(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<CrashReportList>, Status> {
        Ok(Response::new(self.mgr.list_crash_reports()))
    }

    async fn export_diagnostics(
        &self,
        request: Request<ExportDiagnosticsRequest>,
    ) -> Result<Response<ExportDiagnosticsResponse>, Status> {
        let req = request.into_inner();
        if self.tunnel_restricted
            && (!req.inline
                || !req.destination_path.is_empty()
                || !req.extra_files.is_empty()
                || !req.generic_files.is_empty())
        {
            return Err(Status::permission_denied(
                "only inline diagnostics, without a path or files, on the tunnel control service",
            ));
        }
        self.mgr
            .export_diagnostics(&req)
            .map(Response::new)
            .map_err(Status::internal)
    }

    async fn fetch_url(
        &self,
        request: Request<FetchUrlRequest>,
    ) -> Result<Response<FetchUrlResponse>, Status> {
        if self.tunnel_restricted {
            return Err(Status::permission_denied(
                "FetchUrl is not allowed on the tunnel control service",
            ));
        }
        let req = request.into_inner();
        crate::fetch::fetch_url(&self.mgr, &req)
            .await
            .map(Response::new)
    }

    type DownloadFileStream = BoxStream<DownloadFileProgress>;

    async fn download_file(
        &self,
        request: Request<DownloadFileRequest>,
    ) -> Result<Response<Self::DownloadFileStream>, Status> {
        if self.tunnel_restricted {
            return Err(Status::permission_denied(
                "DownloadFile is not allowed on the tunnel control service",
            ));
        }
        let req = request.into_inner();
        let (tx, rx) = mpsc::channel(32);
        crate::fetch::spawn_download_file(Arc::clone(&self.mgr), req, tx)?;
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn start_deep_search(
        &self,
        request: Request<DeepSearchRequest>,
    ) -> Result<Response<HResponse>, Status> {
        let tag = request.into_inner().tag;
        let _ = self
            .mgr
            .url_test(&UrlTestRequest {
                tag,
                tags: Vec::new(),
            })
            .await;
        Ok(Response::new(HResponse {
            code: ResponseCode::Ok as i32,
            message: String::new(),
        }))
    }

    type CheckServicesStream = BoxStream<ServiceCheckReport>;

    async fn check_services(
        &self,
        request: Request<ServiceCheckRequest>,
    ) -> Result<Response<Self::CheckServicesStream>, Status> {
        let box_inst = self
            .mgr
            .box_instance()
            .ok_or_else(|| Status::failed_precondition("core is not running"))?;
        let tag = request.into_inner().tag;
        let (tx, rx) = mpsc::channel(32);
        crate::service_check::spawn_service_check(box_inst, tag, tx);
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn encodify_encode(
        &self,
        request: Request<EncodifyEncodeRequest>,
    ) -> Result<Response<EncodifyEncodeResponse>, Status> {
        Ok(Response::new(crate::protect::handle_encodify_encode(
            &request.into_inner(),
        )))
    }

    async fn encodify_decode(
        &self,
        request: Request<EncodifyDecodeRequest>,
    ) -> Result<Response<EncodifyDecodeResponse>, Status> {
        Ok(Response::new(crate::protect::handle_encodify_decode(
            &request.into_inner(),
        )))
    }

    async fn config_encrypt(
        &self,
        request: Request<ConfigEncryptRequest>,
    ) -> Result<Response<ConfigEncryptResponse>, Status> {
        Ok(Response::new(crate::protect::handle_config_encrypt(
            &request.into_inner(),
        )))
    }

    async fn config_inspect(
        &self,
        request: Request<ConfigInspectRequest>,
    ) -> Result<Response<ConfigInspectResponse>, Status> {
        Ok(Response::new(crate::protect::handle_config_inspect(
            &request.into_inner(),
        )))
    }

    async fn clear_used_marks(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<HResponse>, Status> {
        match self.mgr.used_marks.clear() {
            Ok(()) => Ok(Response::new(HResponse {
                code: ResponseCode::Ok as i32,
                message: String::new(),
            })),
            Err(err) => {
                self.mgr.emit_log(
                    LogLevel::Warning,
                    LogType::Core,
                    format!("clearing the used marks: {err}"),
                );
                Ok(Response::new(HResponse {
                    code: ResponseCode::Failed as i32,
                    message: err,
                }))
            }
        }
    }

    type NetworkCheckStream = BoxStream<NetworkCheckReport>;

    async fn network_check(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<Self::NetworkCheckStream>, Status> {
        if self.tunnel_restricted {
            return Err(Status::permission_denied(
                "NetworkCheck is not allowed on the tunnel control service",
            ));
        }
        let (tx, rx) = mpsc::channel(32);
        crate::network_check::spawn_network_check(tx);
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    type FilternetReportStream = BoxStream<FilternetReportEvent>;

    async fn filternet_report(
        &self,
        _request: Request<FilternetReportRequest>,
    ) -> Result<Response<Self::FilternetReportStream>, Status> {
        Err(Status::unimplemented(
            "FilternetReport requires github.com/v7lthronyx1/filternet (not yet ported to Rust)",
        ))
    }

    type ConnectionsListenerStream = BoxStream<ConnectionList>;

    async fn connections_listener(
        &self,
        request: Request<ConnectionsRequest>,
    ) -> Result<Response<Self::ConnectionsListenerStream>, Status> {
        let (tx, rx) = mpsc::channel(16);
        crate::connections::spawn_connections_listener(
            Arc::clone(&self.mgr),
            request.into_inner(),
            tx,
        );
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn close_connection(
        &self,
        request: Request<CloseConnectionRequest>,
    ) -> Result<Response<HResponse>, Status> {
        crate::connections::close_connection(&self.mgr, &request.into_inner()).map(Response::new)
    }

    async fn test_route(
        &self,
        request: Request<RouteTestRequest>,
    ) -> Result<Response<RouteTestResponse>, Status> {
        Ok(Response::new(
            crate::connections::test_route(&self.mgr, &request.into_inner()).await,
        ))
    }

    type AppControlListenerStream = BoxStream<AppControlRequest>;

    async fn app_control_listener(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<Self::AppControlListenerStream>, Status> {
        if self.tunnel_restricted {
            return Err(Status::permission_denied(
                "AppControlListener is not allowed on the tunnel control service",
            ));
        }
        let relay = Arc::clone(&self.mgr.app_control);
        let (listener_id, mut rx_req) = relay.subscribe();
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    item = rx_req.recv() => match item {
                        Some(req) => {
                            if tx.send(Ok(req)).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
            relay.unsubscribe(listener_id);
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn app_control_reply(
        &self,
        request: Request<AppControlResponse>,
    ) -> Result<Response<Empty>, Status> {
        if self.tunnel_restricted {
            return Err(Status::permission_denied(
                "AppControlReply is not allowed on the tunnel control service",
            ));
        }
        self.mgr.app_control.reply(request.into_inner());
        Ok(Response::new(Empty {}))
    }

    async fn app_control(
        &self,
        request: Request<AppControlRequest>,
    ) -> Result<Response<AppControlResponse>, Status> {
        if self.tunnel_restricted {
            return Err(Status::permission_denied(
                "AppControl is not allowed on the tunnel control service",
            ));
        }
        self.mgr
            .app_control
            .request(request.into_inner(), APP_CONTROL_TIMEOUT)
            .await
            .map(Response::new)
    }
}

fn bind_std_tcp(listen_addr: &str) -> Result<std::net::TcpListener, String> {
    let sock_addr: SocketAddr = listen_addr
        .parse()
        .map_err(|e| format!("invalid listen address {listen_addr}: {e}"))?;
    if sock_addr.port() != 0 && is_port_in_use(sock_addr.port()) {
        return Err(format!("port {} is already in use", sock_addr.port()));
    }
    let std_lis = std::net::TcpListener::bind(sock_addr)
        .map_err(|e| format!("failed to listen on {listen_addr}: {e}"))?;
    std_lis
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;
    Ok(std_lis)
}

pub fn grpc_listen_address(mgr: &CoreManager, mode: SetupMode) -> String {
    mgr.grpc_listen_address(mode)
}

fn listens_on(address: &str, listen: &str) -> bool {
    if address == listen || listen.is_empty() {
        return true;
    }
    let Ok(req_addr) = listen.parse::<SocketAddr>() else {
        return false;
    };
    if req_addr.port() != 0 {
        return false;
    }
    address
        .parse::<SocketAddr>()
        .is_ok_and(|bound| bound.ip() == req_addr.ip())
}

/// Starts a `Core` + `Hello` gRPC server according to `SetupMode` (`mTLS` for `GRPC_NORMAL` &
/// `GRPC_BACKGROUND`, cleartext `h2c` for `GRPC_NORMAL_INSECURE` & `GRPC_BACKGROUND_INSECURE`).
pub fn start_grpc_server_by_mode(
    mgr: &Arc<CoreManager>,
    listen_addr: &str,
    mode: SetupMode,
) -> Result<(), String> {
    let mode_key = mode as i32;
    {
        let mut servers = mgr.grpc_servers.lock();
        if servers.contains_key(&mode_key) {
            let bound = mgr
                .grpc_addresses
                .lock()
                .get(&mode_key)
                .cloned()
                .unwrap_or_default();
            if listens_on(&bound, listen_addr) {
                return Ok(());
            }
            mgr.emit_log(
                LogLevel::Warning,
                LogType::Core,
                format!("grpcServer moves from {bound} to {listen_addr}"),
            );
            if let Some(old_tok) = servers.remove(&mode_key) {
                old_tok.cancel();
            }
            mgr.grpc_addresses.lock().remove(&mode_key);
        }
    }

    let is_mtls = matches!(mode, SetupMode::GrpcNormal | SetupMode::GrpcBackground);
    let tls_cfg = if is_mtls {
        let wd = mgr.paths.read().working_dir.clone();
        Some(mgr.mtls.build_tls_server_config(&wd)?)
    } else {
        None
    };

    let std_lis = bind_std_tcp(listen_addr)?;
    let actual_addr = std_lis
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| listen_addr.to_string());
    let cancel = CancelToken::new();
    mgr.grpc_servers.lock().insert(mode_key, cancel.clone());
    mgr.grpc_addresses.lock().insert(mode_key, actual_addr);

    let core_svc = CoreServer::new(CoreGrpcService::new(Arc::clone(mgr), false))
        .accept_compressed(CompressionEncoding::Gzip)
        .send_compressed(CompressionEncoding::Gzip);
    let hello_svc = HelloServer::new(HelloService);

    let cleanup_mgr = Arc::clone(mgr);
    let cleanup_cancel = cancel.clone();
    mgr.rt.spawn(async move {
        let Ok(listener) = TcpListener::from_std(std_lis) else {
            return;
        };
        if let Some(server_cfg) = tls_cfg {
            let acceptor = TlsAcceptor::from(server_cfg);
            let (tx, rx) = mpsc::channel::<Result<MtlsStream, std::io::Error>>(64);
            let accept_cancel = cancel.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = accept_cancel.cancelled() => break,
                        res = listener.accept() => {
                            let Ok((tcp, _)) = res else { break; };
                            let _ = tcp.set_nodelay(true);
                            let acc = acceptor.clone();
                            let tx_c = tx.clone();
                            tokio::spawn(async move {
                                if let Ok(tls) = acc.accept(tcp).await {
                                    let _ = tx_c.send(Ok(MtlsStream(tls))).await;
                                }
                            });
                        }
                    }
                }
            });
            let _ = Server::builder()
                .add_service(core_svc)
                .add_service(hello_svc)
                .serve_with_incoming_shutdown(ReceiverStream::new(rx), async move {
                    cancel.cancelled().await;
                })
                .await;
        } else {
            let (tx, rx) = mpsc::channel::<Result<TcpStream, std::io::Error>>(64);
            let accept_cancel = cancel.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = accept_cancel.cancelled() => break,
                        res = listener.accept() => {
                            let Ok((tcp, _)) = res else { break; };
                            let _ = tcp.set_nodelay(true);
                            if tx.send(Ok(tcp)).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            let _ = Server::builder()
                .add_service(core_svc)
                .add_service(hello_svc)
                .serve_with_incoming_shutdown(ReceiverStream::new(rx), async move {
                    cancel.cancelled().await;
                })
                .await;
        }
        cleanup_cancel.cancel();
        let mut servers = cleanup_mgr.grpc_servers.lock();
        let mut addrs = cleanup_mgr.grpc_addresses.lock();
        if servers.get(&mode_key).is_some_and(CancelToken::is_cancelled) {
            servers.remove(&mode_key);
            addrs.remove(&mode_key);
        }
    });

    Ok(())
}

/// Starts a standalone cleartext `Core` + `Hello` gRPC server (`StartCoreGrpcServer` C-ABI).
pub fn start_standalone_core_grpc_server(
    mgr: &Arc<CoreManager>,
    listen_addr: &str,
) -> Result<CancelToken, String> {
    let std_lis = bind_std_tcp(listen_addr)?;
    let cancel = CancelToken::new();
    let cancel_ret = cancel.clone();
    let core_svc = CoreServer::new(CoreGrpcService::new(Arc::clone(mgr), false))
        .accept_compressed(CompressionEncoding::Gzip)
        .send_compressed(CompressionEncoding::Gzip);
    let hello_svc = HelloServer::new(HelloService);

    mgr.rt.spawn(async move {
        let Ok(listener) = TcpListener::from_std(std_lis) else {
            return;
        };
        let (tx, rx) = mpsc::channel::<Result<TcpStream, std::io::Error>>(64);
        let accept_cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = accept_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((tcp, _)) = res else { break; };
                        let _ = tcp.set_nodelay(true);
                        if tx.send(Ok(tcp)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let _ = Server::builder()
            .add_service(core_svc)
            .add_service(hello_svc)
            .serve_with_incoming_shutdown(ReceiverStream::new(rx), async move {
                cancel.cancelled().await;
            })
            .await;
    });

    Ok(cancel_ret)
}

/// Starts the secret-protected `Tunnel` / `AdminBG` control gRPC server over a pre-bound listener.
pub fn spawn_tunnel_control_server(
    mgr: &Arc<CoreManager>,
    std_lis: std::net::TcpListener,
    secret: String,
    admin_bg: Option<AdminBgGrpcService>,
) -> CancelToken {
    let cancel = CancelToken::new();
    let cancel_ret = cancel.clone();
    let auth_layer = TunnelAuthLayer {
        secret: Arc::new(secret),
        allow_admin_bg: admin_bg.is_some(),
    };
    let core_svc = CoreServer::new(CoreGrpcService::new(Arc::clone(mgr), true))
        .accept_compressed(CompressionEncoding::Gzip)
        .send_compressed(CompressionEncoding::Gzip);
    let hello_svc = HelloServer::new(HelloService);

    mgr.rt.spawn(async move {
        let Ok(listener) = TcpListener::from_std(std_lis) else {
            return;
        };
        let (tx, rx) = mpsc::channel::<Result<TcpStream, std::io::Error>>(64);
        let accept_cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = accept_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((tcp, _)) = res else { break; };
                        let _ = tcp.set_nodelay(true);
                        if tx.send(Ok(tcp)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let mut builder = Server::builder().layer(auth_layer);
        if let Some(bg_svc) = admin_bg {
            let router = builder
                .add_service(HiddifyAdminBgServer::new(bg_svc))
                .add_service(core_svc)
                .add_service(hello_svc);
            let _ = router
                .serve_with_incoming_shutdown(ReceiverStream::new(rx), async move {
                    cancel.cancelled().await;
                })
                .await;
        } else {
            let router = builder.add_service(core_svc).add_service(hello_svc);
            let _ = router
                .serve_with_incoming_shutdown(ReceiverStream::new(rx), async move {
                    cancel.cancelled().await;
                })
                .await;
        }
    });

    cancel_ret
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::hcore::CoreStates;
    use crate::state::{GLOBAL_CORE_TEST_LOCK, global_core};

    #[test]
    fn test_allow_core_method_parity() {
        for allowed in [
            "/hcore.Core/ClearUsedMarks",
            "/hcore.Core/StartDeepSearch",
            "/hcore.Core/ConnectionsListener",
            "/hcore.Core/CloseConnection",
            "/hcore.Core/TestRoute",
        ] {
            assert!(allow_core_method(allowed), "expected allowed: {allowed}");
        }
        for denied in [
            "/hcore.Core/FetchUrl",
            "/hcore.Core/DownloadFile",
            "/hcore.Core/NetworkCheck",
            "/hcore.Core/FilternetReport",
            "/hcore.Core/AppControl",
            "/hcore.Core/AppControlListener",
            "/hcore.Core/AppControlReply",
            "/hcore.Core/Stop",
            "/hcore.Core/Close",
        ] {
            assert!(!allow_core_method(denied), "expected denied: {denied}");
        }
    }

    #[test]
    fn test_core_close_preserves_service_and_only_cancels_mode() {
        let _guard = GLOBAL_CORE_TEST_LOCK.lock();
        let mgr = Arc::clone(global_core());
        let bg_tok = CancelToken::new();
        let other_tok = CancelToken::new();
        let run_tok = CancelToken::new();
        let start_tok = CancelToken::new();
        let prev_run = mgr.run_cancel.lock().clone();
        let prev_start = mgr.start_cancel.lock().clone();
        let prev_state = mgr.current_state();

        *mgr.run_cancel.lock() = run_tok.clone();
        *mgr.start_cancel.lock() = start_tok.clone();
        mgr.core_state
            .store(CoreStates::Started as i32, std::sync::atomic::Ordering::Release);
        mgr.grpc_servers
            .lock()
            .insert(SetupMode::GrpcBackground as i32, bg_tok.clone());
        mgr.grpc_addresses.lock().insert(
            SetupMode::GrpcBackground as i32,
            "127.0.0.1:17099".to_string(),
        );
        mgr.grpc_servers
            .lock()
            .insert(SetupMode::GrpcBackgroundInsecure as i32, other_tok.clone());

        let svc = CoreGrpcService::new(Arc::clone(&mgr), false);
        mgr.rt.block_on(async {
            svc.close(Request::new(CloseRequest {
                mode: SetupMode::GrpcBackground as i32,
            }))
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
        });

        assert!(bg_tok.is_cancelled());
        assert!(mgr.grpc_listen_address(SetupMode::GrpcBackground).is_empty());
        assert!(!other_tok.is_cancelled());
        assert!(!run_tok.is_cancelled());
        assert!(!start_tok.is_cancelled());
        assert_eq!(mgr.current_state(), CoreStates::Started);

        mgr.grpc_servers
            .lock()
            .remove(&(SetupMode::GrpcBackgroundInsecure as i32));
        *mgr.run_cancel.lock() = prev_run;
        *mgr.start_cancel.lock() = prev_start;
        mgr.core_state
            .store(prev_state as i32, std::sync::atomic::Ordering::Release);
    }

    #[test]
    fn test_filternet_report_returns_unimplemented() {
        let mgr = Arc::clone(global_core());
        let svc = CoreGrpcService::new(Arc::clone(&mgr), false);
        let status = mgr.rt.block_on(async {
            svc.filternet_report(Request::new(FilternetReportRequest::default()))
                .await
                .err()
                .expect("expected unimplemented")
        });
        assert_eq!(status.code(), tonic::Code::Unimplemented);
        assert!(status.message().contains("filternet"));
    }

    #[test]
    fn test_listens_on_and_port_zero_binding() {
        let _guard = GLOBAL_CORE_TEST_LOCK.lock();
        assert!(listens_on("127.0.0.1:17078", "127.0.0.1:17078"));
        assert!(listens_on("127.0.0.1:17078", "127.0.0.1:0"));
        assert!(listens_on("127.0.0.1:17078", ""));
        assert!(!listens_on("127.0.0.1:17078", "127.0.0.1:17079"));
        assert!(!listens_on("127.0.0.1:17078", "[::1]:0"));

        let mgr = Arc::clone(global_core());
        start_grpc_server_by_mode(&mgr, "127.0.0.1:0", SetupMode::GrpcBackgroundInsecure).unwrap();
        let addr = grpc_listen_address(&mgr, SetupMode::GrpcBackgroundInsecure);
        let parsed: SocketAddr = addr.parse().expect("valid bound addr");
        assert_ne!(parsed.port(), 0);
        if let Some(tok) = mgr
            .grpc_servers
            .lock()
            .remove(&(SetupMode::GrpcBackgroundInsecure as i32))
        {
            tok.cancel();
        }
        mgr.grpc_addresses
            .lock()
            .remove(&(SetupMode::GrpcBackgroundInsecure as i32));
    }
}
