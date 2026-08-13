use crate::error::{NethernetError, Result};
use crate::protocol::constants::{
    DEFAULT_PACKET_CHANNEL_CAPACITY, MAX_MESSAGE_SIZE, RELIABLE_CHANNEL, UNRELIABLE_CHANNEL,
};
use crate::protocol::{Message, MessageSegment};
use bytes::Bytes;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex, mpsc};
use tokio::time::{Instant, sleep};
use tokio_util::sync::CancellationToken;
use tracing;
use webrtc::data::data_channel::DataChannel as DetachedDataChannel;
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice_transport::ice_connection_state::RTCIceConnectionState;
use webrtc::peer_connection::RTCPeerConnection;

/// How long [`Session::close`] waits for queued data to reach the peer.
///
/// Generous on purpose: the cost of waiting too long is a slow close, and the cost of
/// not waiting is silently losing whatever was written last.
pub const DEFAULT_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// How often [`Session::flush`] re-checks the send queue.
const FLUSH_POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Default)]
struct CleanupState {
    lock: Mutex<()>,
    complete: AtomicBool,
}

/// Observes every raw data-channel message as it arrives, remaining-segment
/// counter byte included, before it is parsed or reassembled.
///
/// Exists because the alternative is unusable: [`RTCDataChannel::on_message`] holds
/// exactly one handler, so a caller who wants both to consume messages through a
/// [`Session`] and to log or capture them has to choose. Arguments are the channel
/// label and the bytes exactly as they arrived.
pub type SegmentInspector = Arc<dyn Fn(&str, &Bytes) + Send + Sync>;

/// The two detached data channels a [`Session`] can be built from, with their
/// options.
///
/// Detaching is the only way to receive a conformant NetherNet message.
/// `webrtc`'s own callback read loop uses a 65535-byte buffer
/// (`DATA_CHANNEL_BUFFER_SIZE`), and `read_data_channel` *closes the stream* when a
/// message does not fit, so a peer honouring the `a=max-message-size:262144` we
/// advertise can kill the channel simply by using it. Detached, the buffer is ours.
///
/// Requires
/// [`SettingEngine::detach_data_channels`](webrtc::api::setting_engine::SettingEngine::detach_data_channels)
/// on the API that created the peer connection, and [`RTCDataChannel::detach`] only
/// succeeds once the channel is open — inside an `on_data_channel` callback it is
/// still `Connecting`, so detach from `on_open`.
pub struct DetachedChannels {
    /// `ReliableDataChannel`. Everything [`Session::recv`] yields comes from here.
    pub reliable: Arc<DetachedDataChannel>,
    /// `UnreliableDataChannel`. Read to keep its SCTP stream drained; see
    /// [`Session::from_detached_channels`] for what happens to its messages.
    pub unreliable: Arc<DetachedDataChannel>,
    /// Optional observer for raw segments on both channels.
    pub inspector: Option<SegmentInspector>,
    /// Capacity of the queue of reassembled messages awaiting [`Session::recv`].
    pub capacity: usize,
}

impl DetachedChannels {
    /// The two channels, no inspector, default queue capacity.
    pub fn new(reliable: Arc<DetachedDataChannel>, unreliable: Arc<DetachedDataChannel>) -> Self {
        Self {
            reliable,
            unreliable,
            inspector: None,
            capacity: DEFAULT_PACKET_CHANNEL_CAPACITY,
        }
    }

    /// Observe every raw segment on both channels before it is reassembled.
    pub fn inspecting_segments(mut self, inspector: SegmentInspector) -> Self {
        self.inspector = Some(inspector);
        self
    }
}

/// WebRTC session manager
pub struct Session {
    /// `None` for a session built by [`Session::from_detached_channels`], where the
    /// caller drives ICE, DTLS and SCTP itself and there is no
    /// [`RTCPeerConnection`] to own.
    peer_connection: Option<Arc<RTCPeerConnection>>,
    reliable_channel: Arc<Mutex<Option<Arc<RTCDataChannel>>>>,
    unreliable_channel: Arc<Mutex<Option<Arc<RTCDataChannel>>>>,
    /// Detached counterparts of the two channels above. A session uses one pair or
    /// the other, never both.
    reliable_detached: Arc<Mutex<Option<Arc<DetachedDataChannel>>>>,
    unreliable_detached: Arc<Mutex<Option<Arc<DetachedDataChannel>>>>,
    message_buffer: Arc<Mutex<Message>>,
    /// Held for the whole of a segmented write, so two concurrent [`Session::send`]
    /// calls cannot interleave their segments. Interleaving is not a local problem:
    /// it faults the *remote* reassembler, which reports a sequence error for a
    /// message it received perfectly.
    reliable_write: Arc<Mutex<()>>,
    packet_tx: mpsc::Sender<Bytes>,
    packet_rx: Arc<Mutex<mpsc::Receiver<Bytes>>>,
    /// Cancelled on closure, by [`Session::close`] or by a framing fault in a read
    /// loop. A token rather than a flag so a [`Session::recv`] already parked on an
    /// empty queue wakes up instead of waiting for its caller's timeout.
    closed: CancellationToken,
    cleanup: Arc<CleanupState>,
}

impl Session {
    /// Creates a Session using the default packet channel capacity.
    pub fn new(peer_connection: Arc<RTCPeerConnection>) -> Self {
        Self::with_capacity(peer_connection, DEFAULT_PACKET_CHANNEL_CAPACITY)
    }

    /// Creates a Session backed by the given RTCPeerConnection and a bounded packet channel with the specified capacity.
    pub fn with_capacity(peer_connection: Arc<RTCPeerConnection>, capacity: usize) -> Self {
        let mut session = Self::empty(capacity);
        session.peer_connection = Some(peer_connection);
        session
    }

    /// Creates a Session over two already-open **detached** data channels, reading
    /// each in a task of its own.
    ///
    /// Use this when the caller owns the ICE, DTLS and SCTP transports directly
    /// rather than through an [`RTCPeerConnection`] — which is what
    /// `df-mc/go-nethernet` does, and what any implementation must do to hand-write
    /// the session description vanilla Bedrock expects.
    ///
    /// Two behaviours worth knowing:
    ///
    /// * A framing fault — a message under two bytes, a remaining-segment counter
    ///   that does not decrement by one, or any segmented message on
    ///   `UnreliableDataChannel` — closes the session. That is go-nethernet's rule:
    ///   once a segment sequence is broken the message can never be completed, so
    ///   continuing would deliver silently truncated data.
    /// * Messages reassembled on `UnreliableDataChannel` are handed to the
    ///   inspector, logged, and dropped. [`Session::recv`] yields the reliable
    ///   channel only, matching go-nethernet's `Conn.Read`/`ReadPacket`; its own
    ///   comment notes the unreliable channel "seems to be unused" by the game. The
    ///   channel is still read so its SCTP stream cannot stall.
    pub fn from_detached_channels(channels: DetachedChannels) -> Self {
        let DetachedChannels {
            reliable,
            unreliable,
            inspector,
            capacity,
        } = channels;

        let session = Self::empty(capacity);
        let detached_channels = Arc::new([Arc::clone(&reliable), Arc::clone(&unreliable)]);

        spawn_detached_reader(
            Arc::clone(&reliable),
            RELIABLE_CHANNEL,
            Some(session.packet_tx.clone()),
            inspector.clone(),
            session.closed.clone(),
            Arc::clone(&detached_channels),
            Arc::clone(&session.cleanup),
        );
        spawn_detached_reader(
            Arc::clone(&unreliable),
            UNRELIABLE_CHANNEL,
            None,
            inspector,
            session.closed.clone(),
            detached_channels,
            Arc::clone(&session.cleanup),
        );

        *session
            .reliable_detached
            .try_lock()
            .expect("a fresh session is unshared") = Some(reliable);
        *session
            .unreliable_detached
            .try_lock()
            .expect("a fresh session is unshared") = Some(unreliable);

        session
    }

    fn empty(capacity: usize) -> Self {
        let (packet_tx, packet_rx) = mpsc::channel(capacity);

        Self {
            peer_connection: None,
            reliable_channel: Arc::new(Mutex::new(None)),
            unreliable_channel: Arc::new(Mutex::new(None)),
            reliable_detached: Arc::new(Mutex::new(None)),
            unreliable_detached: Arc::new(Mutex::new(None)),
            message_buffer: Arc::new(Mutex::new(Message::new())),
            reliable_write: Arc::new(Mutex::new(())),
            packet_tx,
            packet_rx: Arc::new(Mutex::new(packet_rx)),
            closed: CancellationToken::new(),
            cleanup: Arc::new(CleanupState::default()),
        }
    }

    /// Attaches a reliable RTCDataChannel to the session and route incoming message segments into the session's reassembly pipeline.
    ///
    /// The provided channel will receive an `on_message` handler that decodes incoming bytes as `MessageSegment`s, accumulates segments in the session's internal buffer, and forwards completed messages to the session's packet receiver. The channel is then stored as the session's reliable data channel.
    pub async fn set_reliable_channel(&self, channel: Arc<RTCDataChannel>) -> Result<()> {
        let message_buffer = self.message_buffer.clone();
        let packet_tx = self.packet_tx.clone();

        channel.on_message(Box::new(move |msg| {
            let data = msg.data.clone();
            let buffer = message_buffer.clone();
            let tx = packet_tx.clone();

            Box::pin(async move {
                let data_len = data.len();
                match MessageSegment::decode(data.clone()) {
                    Ok(segment) => {
                        let result = {
                            let mut buf = buffer.lock().await;
                            buf.add_segment(segment)
                        };
                        match result {
                            Ok(Some(complete_msg)) => {
                                // Use async send to handle backpressure with bounded channel
                                // If send fails, it means the receiver has been dropped
                                let _ = tx.send(complete_msg).await;
                            }
                            Ok(None) => {
                                tracing::debug!("incomplete segment added to buffer, waiting for more segments");
                            }
                            Err(e) => {
                                tracing::warn!("failed to add segment to buffer: {:?}, data length: {}", e, data_len);
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            "failed to decode message segment: {:?}, data length: {}, data preview: {:?}",
                            e,
                            data_len,
                            &data.as_ref()[..data_len.min(64)]
                        );
                    }
                }
            })
        }));

        *self.reliable_channel.lock().await = Some(channel);
        Ok(())
    }

    /// Attaches an unreliable RTC data channel to the session.
    ///
    /// Replaces any previously set unreliable data channel with the provided one.
    pub async fn set_unreliable_channel(&self, channel: Arc<RTCDataChannel>) -> Result<()> {
        *self.unreliable_channel.lock().await = Some(channel);
        Ok(())
    }

    /// Sends data over the session using the reliable data channel, splitting the payload into protocol segments as needed.
    ///
    /// # Errors
    ///
    /// - Returns `NethernetError::ConnectionClosed` if the session has been closed.
    /// - Returns `NethernetError::DataChannel(...)` if the reliable channel is not set or if sending a segment fails.
    /// - Returns any error produced by `Message::split_into_segments` when segmenting the input.
    pub async fn send(&self, data: Bytes) -> Result<()> {
        if self.closed.is_cancelled() {
            return Err(NethernetError::ConnectionClosed);
        }

        let detached = self.reliable_detached.lock().await.clone();
        let attached = if detached.is_none() {
            self.reliable_channel.lock().await.clone()
        } else {
            None
        };
        if detached.is_none() && attached.is_none() {
            return Err(NethernetError::DataChannel(
                "Reliable channel not set".to_string(),
            ));
        }

        let segments = Message::split_into_segments(data)?;

        // One writer at a time, for the whole message. Segments of two messages
        // interleaved on the wire decrement out of order, and the peer rejects both.
        let _writing = self.reliable_write.lock().await;
        if self.closed.is_cancelled() {
            return Err(NethernetError::ConnectionClosed);
        }
        for segment in segments {
            let encoded = segment.encode();
            // The two channel types report distinct error enums, so each arm maps to
            // NethernetError itself rather than the match yielding a common Result.
            match (&detached, &attached) {
                (Some(channel), _) => channel
                    .write(&encoded)
                    .await
                    .map_err(|e| NethernetError::DataChannel(e.to_string()))?,
                (None, Some(channel)) => channel
                    .send(&encoded)
                    .await
                    .map_err(|e| NethernetError::DataChannel(e.to_string()))?,
                (None, None) => unreachable!("checked above"),
            };
        }

        Ok(())
    }

    /// Receives the next complete packet from the session.
    ///
    /// This returns the next reassembled message produced by the session's incoming
    /// segment stream. If the session has been closed, or the underlying packet
    /// channel has been closed, this returns `Ok(None)`.
    pub async fn recv(&self) -> Result<Option<Bytes>> {
        if self.closed.is_cancelled() {
            return Ok(None);
        }

        // Lock and receive - the lock is automatically released when MutexGuard
        // goes out of scope at the end of this expression, even if cancelled.
        //
        // Raced against closure, because the Session holds a `packet_tx` of its own:
        // the queue therefore never reaches zero senders, so a plain `recv().await`
        // would park forever on a session that closed while it waited.
        let mut rx = self.packet_rx.lock().await;
        tokio::select! {
            _ = self.closed.cancelled() => Ok(None),
            packet = rx.recv() => Ok(packet),
        }
    }

    /// Shuts down the session by marking it closed and closing any attached data channels and the peer connection.
    ///
    /// Reliable data is **drained first**: see [`Session::flush`]. Skipping that
    /// discards anything still queued, because closing a data channel resets its SCTP
    /// stream and a reset drops outstanding data.
    ///
    /// After this call the session is considered closed. Repeated calls are safe.
    pub async fn close(&self) -> Result<()> {
        // Reject new sends before waiting for a write already in progress. A sender
        // that was queued on the same lock re-checks this state before writing.
        self.closed.cancel();
        let _cleanup = self.cleanup.lock.lock().await;
        if self.cleanup.complete.load(Ordering::Acquire) {
            return Ok(());
        }
        let _writing = self.reliable_write.lock().await;

        // A drained channel is the difference between the peer receiving the last
        // thing written and never seeing it.
        let _ = self.flush(DEFAULT_FLUSH_TIMEOUT).await;

        // Acquire lock, clone the channel, drop the lock, then close
        let reliable = self.reliable_channel.lock().await.clone();
        if let Some(channel) = reliable {
            let _ = channel.close().await;
        }

        let unreliable = self.unreliable_channel.lock().await.clone();
        if let Some(channel) = unreliable {
            let _ = channel.close().await;
        }

        let reliable = self.reliable_detached.lock().await.clone();
        if let Some(channel) = reliable {
            let _ = channel.close().await;
        }

        let unreliable = self.unreliable_detached.lock().await.clone();
        if let Some(channel) = unreliable {
            let _ = channel.close().await;
        }

        if let Some(peer_connection) = &self.peer_connection {
            peer_connection
                .close()
                .await
                .map_err(NethernetError::WebRtc)?;
        }

        self.cleanup.complete.store(true, Ordering::Release);
        Ok(())
    }

    /// Returns the current ICE connection state of the underlying peer connection.
    ///
    /// [`RTCIceConnectionState::Unspecified`] for a session built by
    /// [`Session::from_detached_channels`]: it owns no peer connection, so the ICE
    /// state belongs to whoever drives the transports.
    pub fn connection_state(&self) -> RTCIceConnectionState {
        self.peer_connection
            .as_ref()
            .map(|pc| pc.ice_connection_state())
            .unwrap_or_default()
    }

    /// Gets a clone of the session's RTCPeerConnection.
    ///
    /// `None` for a session built by [`Session::from_detached_channels`].
    pub fn peer_connection(&self) -> Option<Arc<RTCPeerConnection>> {
        self.peer_connection.clone()
    }

    /// Bytes still queued for the peer on the reliable channel.
    ///
    /// `None` if no reliable channel has been installed.
    pub async fn buffered_amount(&self) -> Option<usize> {
        if let Some(channel) = self.reliable_detached.lock().await.clone() {
            return Some(channel.buffered_amount());
        }
        let channel = self.reliable_channel.lock().await.clone();
        match channel {
            Some(channel) => Some(channel.buffered_amount().await),
            None => None,
        }
    }

    /// Wait until everything written has left for the peer, or `timeout` elapses.
    ///
    /// Returns `true` if the queue drained. **Call this before closing** if the last
    /// thing written matters. Closing a data channel resets its SCTP stream
    /// (RFC 6525), `Stream::shutdown` sends that reset immediately without consulting
    /// `buffered_amount`, and a reset discards outstanding data — so a large write
    /// followed promptly by a close reaches the peer only by luck. That is the whole
    /// hazard: the writer sees `Ok`, the reader sees nothing, and nothing logs an
    /// error on either side.
    ///
    /// Only the reliable channel is drained. The unreliable one makes no delivery
    /// promise worth waiting on.
    pub async fn flush(&self, timeout: Duration) -> bool {
        let Some(mut remaining) = self.buffered_amount().await else {
            return true;
        };

        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if remaining == 0 {
                return true;
            }
            sleep(FLUSH_POLL_INTERVAL).await;
            remaining = self.buffered_amount().await.unwrap_or(0);
        }

        remaining = self.buffered_amount().await.unwrap_or(0);
        if remaining > 0 {
            tracing::warn!(remaining, "flush timed out with data still queued");
        }
        remaining == 0
    }

    /// Reports whether the session has been closed.
    pub async fn is_closed(&self) -> bool {
        self.closed.is_cancelled()
    }

    /// Checks if both reliable and unreliable channels are set.
    pub async fn is_fully_connected(&self) -> bool {
        // Avoid holding both locks at once to prevent potential deadlocks
        let reliable_connected = self.reliable_channel.lock().await.is_some()
            || self.reliable_detached.lock().await.is_some();
        if !reliable_connected {
            return false;
        }
        self.unreliable_channel.lock().await.is_some()
            || self.unreliable_detached.lock().await.is_some()
    }

    /// Waits for the WebRTC connection to be fully established.
    ///
    /// This method polls the ICE connection state until it reaches Connected or Completed state,
    /// or returns an error if the connection fails.
    ///
    /// # Errors
    ///
    /// [`NethernetError::InvalidState`] for a session built by
    /// [`Session::from_detached_channels`]. Such a session has no peer connection to
    /// observe, and reporting "connected" for a transport it cannot see would be a
    /// guess — the caller that owns the transports already knows.
    pub async fn wait_for_connection(&self, timeout_ms: Option<u64>) -> Result<()> {
        if self.peer_connection.is_none() {
            return Err(NethernetError::InvalidState(
                "session has no peer connection; the caller owns the transports".to_string(),
            ));
        }

        let timeout = timeout_ms.unwrap_or(5000);
        let max_attempts = (timeout / 100).max(1); // Check every 100ms

        for attempt in 0..max_attempts {
            let state = self.connection_state();

            tracing::trace!(
                "Waiting for WebRTC connection... (attempt {}/{}), state: {:?}",
                attempt + 1,
                max_attempts,
                state
            );

            match state {
                RTCIceConnectionState::Connected | RTCIceConnectionState::Completed => {
                    tracing::info!("WebRTC connection established!");
                    return Ok(());
                }
                RTCIceConnectionState::Failed
                | RTCIceConnectionState::Disconnected
                | RTCIceConnectionState::Closed => {
                    return Err(NethernetError::ConnectionClosed);
                }
                _ => {
                    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
                }
            }
        }

        Err(NethernetError::Timeout)
    }
}

/// Read one detached data channel until it closes or faults.
///
/// `packets` is `Some` only for the reliable channel; the unreliable channel is read
/// to keep its SCTP stream drained and its reassembled messages are logged and
/// dropped, as documented on [`Session::from_detached_channels`].
fn spawn_detached_reader(
    channel: Arc<DetachedDataChannel>,
    label: &'static str,
    packets: Option<mpsc::Sender<Bytes>>,
    inspector: Option<SegmentInspector>,
    closed: CancellationToken,
    detached_channels: Arc<[Arc<DetachedDataChannel>; 2]>,
    cleanup: Arc<CleanupState>,
) {
    tokio::spawn(async move {
        // One counter byte plus a full-size payload: exactly the
        // `a=max-message-size:262144` a NetherNet peer is told it may use. A byte
        // short and `read_data_channel` reports ErrShortBuffer and closes the
        // stream, so undersizing this buffer surfaces as the peer hanging up.
        let mut buf = vec![0u8; 1 + MAX_MESSAGE_SIZE];
        let mut message = Message::new();

        loop {
            let read = tokio::select! {
                _ = closed.cancelled() => return,
                read = channel.read_data_channel(&mut buf) => read,
            };

            let n = match read {
                // The remote reset the stream or shut down its writing half.
                Ok((0, _)) => {
                    tracing::debug!(label, "data channel closed by the remote peer");
                    close_detached_channels(&closed, &detached_channels, &cleanup).await;
                    return;
                }
                Ok((n, _)) => n,
                Err(err) => {
                    tracing::error!(label, reason = %format!("read: {err}"), "closing session on a data channel fault");
                    close_detached_channels(&closed, &detached_channels, &cleanup).await;
                    return;
                }
            };

            let raw = Bytes::copy_from_slice(&buf[..n]);
            if let Some(inspect) = &inspector {
                inspect(label, &raw);
            }

            let segment = match MessageSegment::decode(raw) {
                Ok(segment) => segment,
                Err(err) => {
                    tracing::error!(label, reason = %format!("decode segment: {err}"), "closing session on a data channel fault");
                    close_detached_channels(&closed, &detached_channels, &cleanup).await;
                    return;
                }
            };

            // go-nethernet refuses any segmented message on the unreliable channel:
            // an unordered, non-retransmitted stream can drop a segment, which would
            // leave the reassembler stuck mid-message with no way to notice.
            if packets.is_none() && segment.remaining_segments > 0 {
                tracing::error!(
                    label,
                    reason = %format!("unexpected segment count: {}", segment.remaining_segments),
                    "closing session on a data channel fault"
                );
                close_detached_channels(&closed, &detached_channels, &cleanup).await;
                return;
            }

            let complete = match message.add_segment(segment) {
                Ok(Some(complete)) => complete,
                Ok(None) => continue,
                Err(err) => {
                    tracing::error!(label, reason = %format!("reassemble: {err}"), "closing session on a data channel fault");
                    close_detached_channels(&closed, &detached_channels, &cleanup).await;
                    return;
                }
            };

            match &packets {
                Some(packets) => {
                    if packets.send(complete).await.is_err() {
                        tracing::debug!(label, "session dropped; stopping reader");
                        close_detached_channels(&closed, &detached_channels, &cleanup).await;
                        return;
                    }
                }
                None => tracing::debug!(
                    label,
                    bytes = complete.len(),
                    "discarding a message on the unreliable channel; recv() serves the reliable one"
                ),
            }
        }
    });
}

async fn close_detached_channels(
    closed: &CancellationToken,
    channels: &[Arc<DetachedDataChannel>; 2],
    cleanup: &CleanupState,
) {
    closed.cancel();
    let _cleanup = cleanup.lock.lock().await;
    if cleanup.complete.load(Ordering::Acquire) {
        return;
    }
    for channel in channels {
        let _ = channel.close().await;
    }
    cleanup.complete.store(true, Ordering::Release);
}
