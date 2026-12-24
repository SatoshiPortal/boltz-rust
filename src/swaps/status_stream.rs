use crate::boltz::{InvoiceCreated, InvoiceError, SwapStatus, WsRequest, WsResponse};
use crate::error::Error;
use crate::util::{ensure_rustls_crypto_provider, sleep};
use bitcoin::key::rand::{thread_rng, Rng};
use futures_util::{SinkExt, StreamExt};
use log::{debug, error, info, trace, warn};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, oneshot, watch, Mutex};
use tokio_tungstenite_wasm::{connect, connect_with_protocols, Message, WebSocketStream};

use super::boltz::{ErrorResponse, InvoiceRequest, InvoiceRequestParams, SubscribeRequest};

const NOTIFIER_CAPACITY: usize = 1024;
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(60);

struct BoltzWsConnection {
    ws: WebSocketStream,
}

struct RequestPacket {
    ws_request: WsRequest,
    response_sender: oneshot::Sender<Result<(), Error>>,
}

impl BoltzWsConnection {
    async fn new(url: &str, protocols: Option<&[&str]>) -> Result<Self, Error> {
        ensure_rustls_crypto_provider();

        let ws = if let Some(protocols) = protocols {
            connect_with_protocols(url, protocols).await?
        } else {
            connect(url).await?
        };
        Ok(Self { ws })
    }

    async fn send_request(&mut self, ws_request: &WsRequest) -> Result<(), Error> {
        let t = serde_json::to_string(ws_request)?;
        self.ws.send(Message::text(t)).await?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct BoltzWsConfig {
    pub keep_alive_interval: Duration,
    pub reconnect_delay: Duration,
    pub subscription_timeout: Duration,
    pub protocols: Option<Vec<String>>,
}

impl Default for BoltzWsConfig {
    fn default() -> Self {
        Self {
            keep_alive_interval: Duration::from_secs(15),
            reconnect_delay: Duration::from_secs(2),
            subscription_timeout: Duration::from_secs(5),
            protocols: None,
        }
    }
}

/// Client for the Boltz websocket API.
///
/// [`BoltzWsApi::run_ws_loop`] keeps one connection open, subscribes again to every tracked swap
/// and offer after a reconnect, and sends an application ping every `keep_alive_interval`. When
/// nothing arrives from the server between two pings, the connection is treated as lost.
/// Every reconnect after a failure waits `reconnect_delay`, doubled after each failed attempt up
/// to 60 seconds (or `reconnect_delay` if that is longer), with random jitter.
///
/// The loop stops on [`BoltzWsApi::shutdown`], or when the last handle to the client is dropped.
pub struct BoltzWsApi {
    pub ws_url: String,
    pub config: BoltzWsConfig,
    inner: Arc<Inner>,
}

struct Inner {
    // broadcasts the ids after we got a successful subscription response from boltz
    subscription_notifier: broadcast::Sender<String>,
    pending_subscriptions: Mutex<HashMap<String, SubscribeRequest>>,
    subscriptions: Mutex<HashMap<String, SubscribeRequest>>,

    // communication channel for the requests to the websocket task.
    request_sender: mpsc::Sender<RequestPacket>,
    request_receiver: Mutex<mpsc::Receiver<RequestPacket>>,

    error_notifier: broadcast::Sender<ErrorResponse>,
    invoice_request_notifier: broadcast::Sender<InvoiceRequest>,
    update_notifier: broadcast::Sender<SwapStatus>,

    shutdown: watch::Sender<bool>,
    running: watch::Sender<bool>,
    restart_sender: std::sync::Mutex<Option<oneshot::Sender<()>>>,
}

enum ConnectionEnd {
    Shutdown,
    Restart,
    Lost,
}

struct RunningGuard<'a>(&'a Inner);

impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        self.0.set_disconnected();
        self.0.running.send_replace(false);
    }
}

async fn shutdown_requested(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stopped| *stopped).await;
}

fn reconnect_delay(base: Duration, attempt: u32) -> Duration {
    let cap = base.max(MAX_RECONNECT_DELAY);
    let delay = base.saturating_mul(1 << attempt.min(16)).min(cap);
    let half = delay / 2;
    let half_nanos = u64::try_from(half.as_nanos()).unwrap_or(u64::MAX);
    half + Duration::from_nanos(thread_rng().gen_range(0..=half_nanos))
}

impl BoltzWsApi {
    pub fn new(ws_url: String, config: BoltzWsConfig) -> Self {
        let (request_sender, request_receiver) = mpsc::channel(16);
        let (error_notifier, _) = broadcast::channel(16);
        let (invoice_request_notifier, _) = broadcast::channel(16);
        let (update_notifier, _) = broadcast::channel(NOTIFIER_CAPACITY);
        let (subscription_notifier, _) = broadcast::channel(NOTIFIER_CAPACITY);
        Self {
            ws_url,
            config,
            inner: Arc::new(Inner {
                pending_subscriptions: Mutex::new(HashMap::new()),
                subscriptions: Mutex::new(HashMap::new()),
                request_sender,
                request_receiver: Mutex::new(request_receiver),
                subscription_notifier,
                error_notifier,
                invoice_request_notifier,
                update_notifier,
                shutdown: watch::Sender::new(false),
                running: watch::Sender::new(false),
                restart_sender: std::sync::Mutex::new(None),
            }),
        }
    }

    /// Whether the loop holds an open connection on which every tracked subscription was sent.
    pub async fn is_connected(&self) -> bool {
        self.inner.restart_sender().is_some()
    }

    pub async fn is_tracking(&self, id: &str) -> bool {
        self.inner.subscriptions.lock().await.contains_key(id)
    }

    pub async fn reconnect(&self) -> Result<(), Error> {
        if let Some(sender) = self.inner.restart_sender().take() {
            sender
                .send(())
                .map_err(|_| Error::Generic("Failed to send restart signal".to_string()))
        } else {
            Err(Error::Generic("Not connected".to_string()))
        }
    }

    /// Stops [`BoltzWsApi::run_ws_loop`] for good and waits until it has closed the connection.
    /// Requests made afterwards fail, and `run_ws_loop` returns at once if called again.
    pub async fn shutdown(&self) {
        self.inner.shutdown.send_replace(true);
        let mut running = self.inner.running.subscribe();
        let _ = running.wait_for(|running| !*running).await;
    }

    pub fn errors(&self) -> broadcast::Receiver<ErrorResponse> {
        self.inner.error_notifier.subscribe()
    }

    /// Status updates of the swaps this client subscribed to. Updates Boltz sends for other swaps
    /// are dropped.
    pub fn updates(&self) -> broadcast::Receiver<SwapStatus> {
        self.inner.update_notifier.subscribe()
    }

    pub fn invoice_requests(&self) -> broadcast::Receiver<InvoiceRequest> {
        self.inner.invoice_request_notifier.subscribe()
    }

    pub async fn swap_ids(&self) -> HashSet<String> {
        self.inner
            .subscriptions
            .lock()
            .await
            .iter()
            .filter_map(|(id, s)| match s {
                SubscribeRequest::SwapUpdate { .. } => Some(id.clone()),
                _ => None,
            })
            .collect()
    }

    async fn wait_for_subscription(
        &self,
        response_receiver: oneshot::Receiver<Result<(), Error>>,
        mut subscriptions: broadcast::Receiver<String>,
        swap_id: &str,
    ) -> Result<(), Error> {
        // First, wait for the result from the subscribe call
        response_receiver
            .await
            .map_err(|_| Error::Generic("Failed to receive subscription response".to_string()))??;

        // Then, wait for the successful subscription response from boltz
        loop {
            match subscriptions.recv().await {
                Ok(id) if id == swap_id => return Ok(()),
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    if self.is_tracking(swap_id).await {
                        return Ok(());
                    }
                }
                Err(broadcast::error::RecvError::Closed) => {
                    return Err(Error::Generic(
                        "Failed to receive subscription notification".to_string(),
                    ))
                }
            }
        }
    }

    async fn queue_request(
        &self,
        ws_request: WsRequest,
    ) -> Result<oneshot::Receiver<Result<(), Error>>, Error> {
        if *self.inner.shutdown.borrow() {
            return Err(Error::Generic("Websocket client is shut down".to_string()));
        }
        let (response_sender, response_receiver) = oneshot::channel();
        self.inner
            .request_sender
            .send(RequestPacket {
                ws_request,
                response_sender,
            })
            .await
            .map_err(|e| Error::Generic(format!("Failed to send request to channel: {e:?}")))?;
        Ok(response_receiver)
    }

    async fn send_request(&self, ws_request: WsRequest, timeout_error: &str) -> Result<(), Error> {
        let response_receiver = self.queue_request(ws_request).await?;
        tokio::select! {
            response = response_receiver => response
                .map_err(|_| Error::Generic("Failed to receive request response".to_string()))?,
            _ = sleep(self.config.subscription_timeout) => Err(Error::Generic(timeout_error.to_string())),
        }
    }

    pub async fn send_invoice_created(&self, id: &str, invoice: &str) -> Result<(), Error> {
        self.send_request(
            WsRequest::Invoice(InvoiceCreated {
                id: id.to_string(),
                invoice: invoice.to_string(),
            }),
            "Send invoice created timeout",
        )
        .await
    }

    pub async fn send_invoice_error(&self, id: &str, error: &str) -> Result<(), Error> {
        self.send_request(
            WsRequest::InvoiceError(InvoiceError {
                id: id.to_string(),
                error: error.to_string(),
            }),
            "Send invoice error timeout",
        )
        .await
    }

    pub async fn subscribe_offer(&self, offer: &str, signature: &str) -> Result<(), Error> {
        let ws_request = WsRequest::subscribe_invoice_request(InvoiceRequestParams {
            offer: offer.to_string(),
            signature: signature.to_string(),
        });
        match self.try_subscribe(ws_request.clone(), offer).await {
            Ok(_) => Ok(()),
            Err(e) => {
                info!(
                    "Failed to subscribe to offer {offer}, forcing reconnect and trying again: {e:?}"
                );
                self.reconnect().await?;
                self.try_subscribe(ws_request, offer).await
            }
        }
    }

    pub async fn subscribe_swap(&self, swap_id: &str) -> Result<(), Error> {
        let ws_request = WsRequest::subscribe_swap_request(swap_id);
        match self.try_subscribe(ws_request.clone(), swap_id).await {
            Ok(_) => Ok(()),
            Err(e) => {
                info!(
                    "Failed to subscribe to swap {swap_id}, forcing reconnect and trying again: {e:?}"
                );
                self.reconnect().await?;
                self.try_subscribe(ws_request, swap_id).await
            }
        }
    }

    async fn try_subscribe(&self, ws_request: WsRequest, id: &str) -> Result<(), Error> {
        let subscriptions = self.inner.subscription_notifier.subscribe();

        if let WsRequest::Subscribe(subscribe_request) = &ws_request {
            let mut pending_subscriptions = self.inner.pending_subscriptions.lock().await;
            pending_subscriptions.insert(id.to_string(), subscribe_request.clone());
        }

        let response_receiver = self.queue_request(ws_request).await?;

        tokio::select! {
            result = self.wait_for_subscription(response_receiver, subscriptions, id) => result,
            _ = sleep(self.config.subscription_timeout) => Err(Error::Generic("Subscription timeout".to_string())),
        }
    }

    /// Runs the connection until [`BoltzWsApi::shutdown`] is called or the last handle to the
    /// client is dropped; the loop does not keep the client alive. Returns at once if a loop is
    /// already running for this client or it was shut down.
    pub async fn run_ws_loop(self: Arc<Self>) {
        let inner = self.inner.clone();
        let ws_url = self.ws_url.clone();
        let config = self.config.clone();
        drop(self);

        let mut started = false;
        inner.running.send_if_modified(|running| {
            if *running {
                false
            } else {
                *running = true;
                started = true;
                true
            }
        });
        if !started {
            return;
        }
        let _guard = RunningGuard(&inner);
        inner.run(&ws_url, &config).await;
    }
}

impl Drop for BoltzWsApi {
    fn drop(&mut self) {
        self.inner.shutdown.send_replace(true);
    }
}

impl Inner {
    fn restart_sender(&self) -> std::sync::MutexGuard<'_, Option<oneshot::Sender<()>>> {
        self.restart_sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn set_disconnected(&self) {
        self.restart_sender().take();
    }

    async fn run(&self, ws_url: &str, config: &BoltzWsConfig) {
        let mut shutdown = self.shutdown.subscribe();
        let mut failed_attempts: u32 = 0;
        let protocols = config
            .protocols
            .as_ref()
            .map(|p| p.iter().map(|s| s.as_ref()).collect::<Vec<_>>());

        loop {
            if *shutdown.borrow() {
                return;
            }

            let connection = tokio::select! {
                _ = shutdown_requested(&mut shutdown) => return,
                connection = BoltzWsConnection::new(ws_url, protocols.as_deref()) => connection,
            };

            let end = match connection {
                Ok(mut connection) => {
                    let end = self
                        .serve(&mut connection, config, &mut shutdown, &mut failed_attempts)
                        .await;
                    self.set_disconnected();
                    tokio::select! {
                        _ = connection.ws.close() => {},
                        _ = sleep(config.subscription_timeout) => {},
                    }
                    end
                }
                Err(e) => {
                    error!("Error connecting to websocket: {e:?}");
                    ConnectionEnd::Lost
                }
            };

            match end {
                ConnectionEnd::Shutdown => return,
                ConnectionEnd::Restart => {}
                ConnectionEnd::Lost => {
                    let delay = reconnect_delay(config.reconnect_delay, failed_attempts);
                    failed_attempts = failed_attempts.saturating_add(1);
                    tokio::select! {
                        _ = shutdown_requested(&mut shutdown) => return,
                        _ = sleep(delay) => {},
                    }
                }
            }
        }
    }

    async fn is_wanted(&self, id: &str) -> bool {
        if self.subscriptions.lock().await.contains_key(id) {
            return true;
        }
        self.pending_subscriptions.lock().await.contains_key(id)
    }

    async fn serve(
        &self,
        connection: &mut BoltzWsConnection,
        config: &BoltzWsConfig,
        shutdown: &mut watch::Receiver<bool>,
        failed_attempts: &mut u32,
    ) -> ConnectionEnd {
        let resubscriptions: Vec<SubscribeRequest> =
            self.subscriptions.lock().await.values().cloned().collect();
        for subscribe_request in resubscriptions {
            if let Err(e) = connection
                .send_request(&WsRequest::Subscribe(subscribe_request.clone()))
                .await
            {
                error!("Error resubscribing to {subscribe_request:?}: {e:?}");
                return ConnectionEnd::Lost;
            }
        }

        let (restart_sender, mut restart_receiver) = oneshot::channel();
        self.restart_sender().replace(restart_sender);

        let keep_alive_interval = config.keep_alive_interval;
        let mut interval = Box::pin(futures_util::stream::unfold((), move |_| async move {
            sleep(keep_alive_interval).await;
            Some(((), ()))
        }));
        let mut heard_since_ping = true;

        loop {
            let mut request_receiver = self.request_receiver.lock().await;
            tokio::select! {
                _ = shutdown_requested(shutdown) => {
                    info!("Received shutdown signal, exiting socket loop");
                    return ConnectionEnd::Shutdown;
                },

                _ = &mut restart_receiver => {
                    info!("Received restart signal, reconnecting");
                    return ConnectionEnd::Restart;
                },

                _ = interval.next() => {
                    if !heard_since_ping {
                        return ConnectionEnd::Lost;
                    }
                    if let Err(e) = connection.send_request(&WsRequest::Ping).await {
                        warn!("Failed to send keep-alive ping: {e:?}");
                        return ConnectionEnd::Lost;
                    }
                    trace!("Sent keep-alive ping");
                    heard_since_ping = false;
                },

                Some(request_packet) = request_receiver.recv() => {
                    if request_packet.response_sender.is_closed() {
                        continue;
                    }
                    match connection.send_request(&request_packet.ws_request).await {
                        Ok(_) => {
                            let _ = request_packet.response_sender.send(Ok(()));
                        }
                        Err(e) => {
                            error!("Failed to send request {:?}: {:?}", request_packet.ws_request, e);
                            let _ = request_packet.response_sender.send(Err(e));
                            return ConnectionEnd::Lost;
                        }
                    }
                },

                maybe_next = connection.ws.next() => match maybe_next {
                    Some(Ok(Message::Close(_))) => {
                        warn!("Received close msg, exiting socket loop");
                        return ConnectionEnd::Lost;
                    },
                    Some(Ok(Message::Text(payload))) => {
                        heard_since_ping = true;
                        let payload = payload.as_str();
                        debug!("Received text msg: {payload:?}");
                        match serde_json::from_str::<WsResponse>(payload) {
                            // Subscribing confirmation
                            Ok(WsResponse::Subscribe(subscribe)) => {
                                let mut pending_subscriptions = self.pending_subscriptions.lock().await;
                                let mut subscriptions = self.subscriptions.lock().await;
                                for id in subscribe.args {
                                    if let Some(subscribe_request) = pending_subscriptions.remove(&id) {
                                        subscriptions.insert(id.clone(), subscribe_request);
                                    }
                                    let _ = self.subscription_notifier.send(id.clone());
                                }
                            }

                            // Lists the ids still subscribed after an unsubscribe request, which
                            // this client never sends.
                            Ok(WsResponse::Unsubscribe(_)) => {}

                            // Status update(s)
                            Ok(WsResponse::Update(update)) => {
                                for update in update.args {
                                    if !self.is_wanted(&update.id).await {
                                        continue;
                                    }
                                    if let Err(e) = self.update_notifier.send(update) {
                                        warn!("Failed to broadcast update: {e}");
                                    }
                                }
                            }

                            // Invoice request(s)
                            Ok(WsResponse::InvoiceRequest(invoice_request)) => {
                                for invoice_request in invoice_request.args {
                                    if let Err(e) = self.invoice_request_notifier.send(invoice_request) {
                                        warn!("Failed to broadcast invoice request: {e}");
                                    }
                                }
                            }

                            // Error response
                            Ok(WsResponse::Error(error)) => {
                                if let Err(e) = self.error_notifier.send(error) {
                                    warn!("Failed to broadcast error: {e}");
                                }
                            }

                            // A response to one of our pings
                            Ok(WsResponse::Pong) => {
                                debug!("Received pong");
                                *failed_attempts = 0;
                            }

                            Ok(WsResponse::Unknown) => {
                                debug!("Ignored a websocket event this version does not know");
                            }

                            // Either an invalid response, or an error related to subscription
                            Err(e) => error!("Failed to parse websocket response: {e:?} - response: {payload}"),
                        }
                    },
                    Some(Ok(msg)) => {
                        heard_since_ping = true;
                        warn!("Unhandled msg: {msg:?}");
                    },
                    Some(Err(e)) => {
                        error!("Received stream error: {e:?}");
                        return ConnectionEnd::Lost;
                    },
                    None => {
                        warn!("Received nothing from the stream");
                        return ConnectionEnd::Lost;
                    },
                },
            }
        }
    }
}
#[cfg(test)]
#[cfg(feature = "regtest")]
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
mod tests {
    use std::sync::Arc;

    use crate::boltz::{
        BoltzApiClientV2, BoltzWsConfig, CreateBolt12OfferRequest, GetBolt12FetchRequest,
        BOLTZ_REGTEST,
    };
    use crate::network::Network;
    use crate::util::setup_logger;
    use serial_test::serial;
    use tokio::sync::oneshot;

    #[macros::async_test_all]
    #[serial]
    async fn test_subscribe_swap() {
        setup_logger();

        let boltz_api_v2 = BoltzApiClientV2::new(BOLTZ_REGTEST.to_string(), None);
        let ws = Arc::new(boltz_api_v2.ws(BoltzWsConfig::default()));

        assert!(!ws.is_connected().await);
        tokio::spawn(ws.clone().run_ws_loop());

        let swap_id = "swap_id";
        ws.subscribe_swap(swap_id).await.unwrap();
        assert!(ws.is_connected().await);
        assert!(ws.is_tracking(swap_id).await);
        let swap_ids = ws.swap_ids().await;
        assert!(swap_ids.contains(swap_id));

        ws.reconnect().await.unwrap();
        // we should resubscribe to the swap internally
        let mut subs = ws.inner.subscription_notifier.subscribe();
        assert_eq!(subs.recv().await.unwrap(), swap_id);
    }

    #[macros::async_test_all]
    #[serial]
    async fn test_subscribe_invoice_request() {
        setup_logger();

        let offer = "lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrcsjgpnk92d4djxzuvgt65hwfn94vm2dfxa5c8pc9zyhgqz6rzfzmk40jsrqwkt9ar7t0q285ag5e3ksng3r0dt32gqm5tuwc4m0ks8pfu6q5nszqm2hw2ruqxzq0hp6r9va4weev8qwm3hq4nmahcshkjaqdzezudyq5qzerxh2gwyna5ge6alhucq80ulhpjkh5aeglz37yekzrc5j0gjfru4e7u9aerf8r6sjwknef73vggr5ye6r8mn2a276g9u48ctjy0p8xm2qnyz6ghmdjux27qkh7t7mres";
        let signature = "0f86a6bc7bc34baeaf6f8a5539af3e20bbd5413e33ee9c214d9cd1821887a810639496bbdbefb2fe7fb1dd094c114ec2d038a9dd925b58683b57b83fa488c2f7";

        let boltz_api_v2 = BoltzApiClientV2::new(BOLTZ_REGTEST.to_string(), None);
        let ws = Arc::new(boltz_api_v2.ws(BoltzWsConfig::default()));

        assert!(!ws.is_connected().await);
        tokio::spawn(ws.clone().run_ws_loop());

        ws.subscribe_offer(offer, signature).await.unwrap();
        assert!(ws.is_connected().await);
        assert!(ws.is_tracking(offer).await);

        ws.reconnect().await.unwrap();
        // we should resubscribe to the offer internally
        let mut subs = ws.inner.subscription_notifier.subscribe();
        assert_eq!(subs.recv().await.unwrap(), offer);
    }

    #[macros::async_test_all]
    #[serial]
    async fn test_receive_invoice_request_error_response() {
        setup_logger();

        let offer = "lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrcsjgpnk92d4djxzuvgt65hwfn94vm2dfxa5c8pc9zyhgqz6rzfzmk40jsrqwkt9ar7t0q285ag5e3ksng3r0dt32gqm5tuwc4m0ks8pfu6q5nszqm2hw2ruqxzq0hp6r9va4weev8qwm3hq4nmahcshkjaqdzezudyq5qzerxh2gwyna5ge6alhucq80ulhpjkh5aeglz37yekzrc5j0gjfru4e7u9aerf8r6sjwknef73vggr5ye6r8mn2a276g9u48ctjy0p8xm2qnyz6ghmdjux27qkh7t7mres";
        let signature = "0f86a6bc7bc34baeaf6f8a5539af3e20bbd5413e33ee9c214d9cd1821887a810639496bbdbefb2fe7fb1dd094c114ec2d038a9dd925b58683b57b83fa488c2f7";

        let boltz_api_v2 = BoltzApiClientV2::new(BOLTZ_REGTEST.to_string(), None);
        let ws = Arc::new(boltz_api_v2.ws(BoltzWsConfig::default()));

        // Register the offer with the server
        let register_offer_result = boltz_api_v2
            .post_bolt12_offer(CreateBolt12OfferRequest {
                offer: offer.to_string(),
                url: None,
            })
            .await;
        if let Err(err) = register_offer_result {
            // Regtest backend keeps state across runs; tolerate re-registering
            // the same static offer used by this test fixture.
            assert!(
                err.to_string().contains("registered already"),
                "unexpected offer registration error: {err}"
            );
        }

        assert!(!ws.is_connected().await);
        tokio::spawn(ws.clone().run_ws_loop());

        ws.subscribe_offer(offer, signature).await.unwrap();
        assert!(ws.is_connected().await);
        assert!(ws.is_tracking(offer).await);

        let mut rx = ws.invoice_requests();

        // Request a BOLT12 invoice in a separate task
        let boltz_api_v2_clone = boltz_api_v2.clone();
        let (complete_sender, complete_receiver) = oneshot::channel();
        tokio::spawn(async move {
            let res = boltz_api_v2_clone
                .get_bolt12_invoice(
                    GetBolt12FetchRequest {
                        offer: offer.to_string(),
                        amount: 1000,
                        note: None,
                    },
                    Network::Testnet,
                )
                .await;
            assert!(res.is_err());

            complete_sender.send(()).unwrap();
        });

        // Handle the WS message
        let req = rx.recv().await.unwrap();
        assert_eq!(req.offer, offer);

        let error = "Failed to create invoice";
        ws.send_invoice_error(&req.id, error).await.unwrap();

        complete_receiver.await.unwrap();
    }
}

#[cfg(test)]
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
mod fault_tests {
    use super::*;
    use serde_json::{json, Value};
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;
    use tokio_tungstenite::tungstenite::Message as ServerMessage;

    type ServerSocket = tokio_tungstenite::WebSocketStream<TcpStream>;

    struct TestServer {
        url: String,
        connections: Arc<AtomicUsize>,
    }

    async fn serve<F, Fut>(handler: F) -> TestServer
    where
        F: Fn(usize, ServerSocket) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = connections.clone();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let index = counter.fetch_add(1, Ordering::SeqCst);
                let handler = handler.clone();
                tokio::spawn(async move {
                    if let Ok(ws) = tokio_tungstenite::accept_async(stream).await {
                        handler(index, ws).await;
                    }
                });
            }
        });
        TestServer { url, connections }
    }

    async fn closed_port_url() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("ws://{}", listener.local_addr().unwrap())
    }

    fn reply(value: Value) -> ServerMessage {
        ServerMessage::text(value.to_string())
    }

    fn subscribed(ids: &Value) -> ServerMessage {
        reply(
            json!({"event": "subscribe", "channel": "swap.update", "args": ids, "timestamp": "0"}),
        )
    }

    fn update(id: &str, status: &str) -> ServerMessage {
        reply(json!({
            "event": "update",
            "channel": "swap.update",
            "args": [{"id": id, "status": status}],
            "timestamp": "0"
        }))
    }

    async fn answer(
        mut ws: ServerSocket,
        pong: bool,
        seen: Option<mpsc::UnboundedSender<Value>>,
        after_subscribe: Vec<ServerMessage>,
    ) {
        while let Some(Ok(msg)) = ws.next().await {
            let ServerMessage::Text(text) = msg else {
                continue;
            };
            let request: Value = serde_json::from_str(text.as_str()).unwrap();
            if let Some(seen) = &seen {
                let _ = seen.send(request.clone());
            }
            let replies = match request["op"].as_str() {
                Some("subscribe") => std::iter::once(subscribed(&request["args"]))
                    .chain(after_subscribe.iter().cloned())
                    .collect(),
                Some("ping") if pong => vec![reply(json!({"event": "pong"}))],
                _ => vec![],
            };
            for msg in replies {
                if ws.send(msg).await.is_err() {
                    return;
                }
            }
        }
    }

    async fn reset(ws: ServerSocket) {
        ws.get_ref().set_zero_linger().unwrap();
        drop(ws);
    }

    fn config() -> BoltzWsConfig {
        BoltzWsConfig {
            keep_alive_interval: Duration::from_secs(30),
            reconnect_delay: Duration::from_millis(20),
            subscription_timeout: Duration::from_secs(2),
            protocols: None,
        }
    }

    fn start(url: &str, config: BoltzWsConfig) -> (Arc<BoltzWsApi>, JoinHandle<()>) {
        let api = Arc::new(BoltzWsApi::new(url.to_string(), config));
        let task = tokio::spawn(api.clone().run_ws_loop());
        (api, task)
    }

    async fn wait_until<F, Fut>(mut condition: F)
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = bool>,
    {
        timeout(Duration::from_secs(5), async {
            while !condition().await {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("condition not reached in time");
    }

    async fn track(api: &BoltzWsApi, id: &str) {
        api.inner.subscriptions.lock().await.insert(
            id.to_string(),
            SubscribeRequest::SwapUpdate {
                args: vec![id.to_string()],
            },
        );
    }

    #[tokio::test]
    async fn request_send_failure_is_returned() {
        let api = BoltzWsApi::new(closed_port_url().await, config());
        let inner = api.inner.clone();
        tokio::spawn(async move {
            let mut requests = inner.request_receiver.lock().await;
            while let Some(packet) = requests.recv().await {
                let _ = packet
                    .response_sender
                    .send(Err(Error::Generic("socket closed".to_string())));
            }
        });

        assert!(api.send_invoice_created("id", "lni1").await.is_err());
        assert!(api.send_invoice_error("id", "failed").await.is_err());
        assert!(api
            .try_subscribe(WsRequest::subscribe_swap_request("id"), "id")
            .await
            .is_err());
        assert!(!api.is_tracking("id").await);
    }

    #[tokio::test]
    async fn requests_fail_at_once_after_shutdown() {
        let (api, task) = start(&closed_port_url().await, config());
        api.shutdown().await;
        timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();

        let result = timeout(
            Duration::from_millis(500),
            api.send_invoice_created("id", "lni1"),
        )
        .await
        .unwrap();
        assert!(result.is_err());
        assert!(api.subscribe_swap("id").await.is_err());
    }

    #[tokio::test]
    async fn not_connected_while_the_server_is_unreachable() {
        let (api, _task) = start(&closed_port_url().await, config());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!api.is_connected().await);
        assert!(api.reconnect().await.is_err());
    }

    #[tokio::test]
    async fn failed_resubscribe_reconnects() {
        let (seen_sender, mut seen) = mpsc::unbounded_channel();
        let server = serve(move |index, ws| {
            let seen = seen_sender.clone();
            async move {
                if index == 0 {
                    reset(ws).await;
                } else {
                    answer(ws, true, Some(seen), vec![]).await;
                }
            }
        })
        .await;

        let api = Arc::new(BoltzWsApi::new(server.url.clone(), config()));
        for i in 0..500 {
            track(&api, &format!("swap-{i}")).await;
        }
        let _task = tokio::spawn(api.clone().run_ws_loop());

        timeout(Duration::from_secs(5), async {
            while let Some(request) = seen.recv().await {
                if request["op"] == "subscribe" && request["args"][0] == "swap-0" {
                    return;
                }
            }
        })
        .await
        .expect("no resubscription after the first connection failed");
        assert!(server.connections.load(Ordering::SeqCst) >= 2);
        wait_until(|| api.is_connected()).await;
    }

    #[tokio::test]
    async fn unsolicited_unsubscribe_is_ignored() {
        let server = serve(|_, ws| {
            answer(
                ws,
                true,
                None,
                vec![
                    reply(json!({
                        "event": "unsubscribe",
                        "channel": "swap.update",
                        "args": ["mine"],
                        "timestamp": "0"
                    })),
                    reply(json!({
                        "event": "unsubscribe",
                        "channel": "swap.update",
                        "args": [],
                        "timestamp": "0"
                    })),
                    update("mine", "swap.created"),
                ],
            )
        })
        .await;
        let (api, _task) = start(&server.url, config());
        let mut updates = api.updates();

        api.subscribe_swap("mine").await.unwrap();
        let status = timeout(Duration::from_secs(5), updates.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.id, "mine");
        assert!(api.is_tracking("mine").await);
        assert!(api.swap_ids().await.contains("mine"));
    }

    async fn assert_backs_off(server: TestServer) {
        let config = BoltzWsConfig {
            reconnect_delay: Duration::from_millis(50),
            ..config()
        };
        let (_api, _task) = start(&server.url, config);
        tokio::time::sleep(Duration::from_millis(1000)).await;
        let connections = server.connections.load(Ordering::SeqCst);
        assert!(
            (3..=6).contains(&connections),
            "{connections} connections in one second"
        );
    }

    #[tokio::test]
    async fn close_storm_backs_off() {
        assert_backs_off(
            serve(|_, mut ws| async move {
                let _ = ws.close(None).await;
            })
            .await,
        )
        .await;
    }

    #[tokio::test]
    async fn stream_error_storm_backs_off() {
        assert_backs_off(serve(|_, ws| reset(ws)).await).await;
    }

    #[test]
    fn reconnect_delay_grows_with_jitter_up_to_the_cap() {
        let base = Duration::from_secs(2);
        for attempt in 0..40 {
            let expected = (base * 2u32.pow(attempt.min(16))).min(MAX_RECONNECT_DELAY);
            let delay = reconnect_delay(base, attempt);
            assert!(delay >= expected / 2 && delay <= expected, "{delay:?}");
        }
        let long = Duration::from_secs(600);
        assert!(reconnect_delay(long, 10) <= long);
        assert_eq!(reconnect_delay(Duration::ZERO, 5), Duration::ZERO);
    }

    fn keep_alive_config() -> BoltzWsConfig {
        BoltzWsConfig {
            keep_alive_interval: Duration::from_millis(50),
            ..config()
        }
    }

    #[tokio::test]
    async fn missing_pong_reconnects() {
        let server = serve(|_, ws| answer(ws, false, None, vec![])).await;
        let (_api, _task) = start(&server.url, keep_alive_config());
        let connections = server.connections.clone();
        wait_until(|| {
            let connections = connections.clone();
            async move { connections.load(Ordering::SeqCst) >= 2 }
        })
        .await;
    }

    #[tokio::test]
    async fn answered_pings_keep_the_connection() {
        let server = serve(|_, ws| answer(ws, true, None, vec![])).await;
        let (api, _task) = start(&server.url, keep_alive_config());
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(server.connections.load(Ordering::SeqCst), 1);
        assert!(api.is_connected().await);
    }

    #[tokio::test]
    async fn updates_of_untracked_swaps_are_dropped() {
        let mut flood: Vec<ServerMessage> = (0..200)
            .map(|i| update(&format!("other-{i}"), "swap.created"))
            .collect();
        flood.extend((0..100).map(|i| update("mine", &format!("status-{i}"))));
        let server = serve(move |_, ws| answer(ws, true, None, flood.clone())).await;
        let (api, _task) = start(&server.url, config());
        let mut updates = api.updates();

        api.subscribe_swap("mine").await.unwrap();
        for i in 0..100 {
            let status = timeout(Duration::from_secs(5), updates.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(status.id, "mine");
            assert_eq!(status.status, format!("status-{i}"));
        }
    }

    #[tokio::test]
    async fn shutdown_stops_the_loop_while_it_waits_to_reconnect() {
        let config = BoltzWsConfig {
            reconnect_delay: Duration::from_secs(600),
            ..config()
        };
        let (api, task) = start(&closed_port_url().await, config);
        tokio::time::sleep(Duration::from_millis(100)).await;

        timeout(Duration::from_secs(5), api.shutdown())
            .await
            .unwrap();
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert!(!api.is_connected().await);
    }

    async fn closing_server() -> (TestServer, mpsc::UnboundedReceiver<()>) {
        let (closed_sender, closed) = mpsc::unbounded_channel();
        let server = serve(move |_, mut ws| {
            let closed_sender = closed_sender.clone();
            async move {
                while let Some(Ok(msg)) = ws.next().await {
                    if let ServerMessage::Close(_) = msg {
                        let _ = closed_sender.send(());
                        return;
                    }
                }
            }
        })
        .await;
        (server, closed)
    }

    #[tokio::test]
    async fn shutdown_closes_the_connection() {
        let (server, mut closed) = closing_server().await;
        let (api, task) = start(&server.url, config());
        wait_until(|| api.is_connected()).await;

        timeout(Duration::from_secs(5), api.shutdown())
            .await
            .unwrap();
        assert!(!api.is_connected().await);
        timeout(Duration::from_secs(5), closed.recv())
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();

        let rerun = timeout(Duration::from_secs(1), api.clone().run_ws_loop()).await;
        assert!(rerun.is_ok());
        assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn dropping_the_client_stops_the_loop() {
        let (server, mut closed) = closing_server().await;
        let (api, task) = start(&server.url, config());
        wait_until(|| api.is_connected()).await;

        drop(api);
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(5), closed.recv())
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_second_loop_does_not_start() {
        let (server, _closed) = closing_server().await;
        let (api, _task) = start(&server.url, config());
        wait_until(|| api.is_connected()).await;

        timeout(Duration::from_secs(1), api.clone().run_ws_loop())
            .await
            .unwrap();
        assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    }
}
