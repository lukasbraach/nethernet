//! `Session::from_detached_channels` over a real SCTP association.
//!
//! These are the only tests that can catch the two `webrtc` limits detaching exists
//! to escape, because both are properties of a live association rather than of the
//! framing code:
//!
//! * **Inbound.** `RTCDataChannel::on_message`'s read loop uses a 65535-byte buffer
//!   (`DATA_CHANNEL_BUFFER_SIZE`), and `read_data_channel` closes the stream when a
//!   message does not fit. So a peer using the `a=max-message-size:262144` it was
//!   offered can kill a callback-driven channel just by using it, and the symptom is
//!   the channel going away rather than an error anybody logs.
//! * **Outbound.** `SctpMaxMessageSize::default()` is `Bounded(65536)` and the
//!   effective cap is `min(remote's a=max-message-size, that)`, so a conformant
//!   262143-byte segment fails with `ErrOutboundPacketTooLarge` unless
//!   `SettingEngine::set_sctp_max_message_size_can_send` is raised *and* the remote
//!   advertises the larger size.
//!
//! Note what the second point implies for the SDP: `webrtc`'s own `create_offer` and
//! `create_answer` omit `a=max-message-size` entirely, so two `RTCPeerConnection`s
//! negotiate 64 KiB with each other no matter what their setting engines say. The
//! attribute is injected below, which is also the reason a NetherNet implementation
//! cannot use the generated description as-is.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use nethernet::protocol::constants::{MAX_MESSAGE_SIZE, RELIABLE_CHANNEL, UNRELIABLE_CHANNEL};
use nethernet::protocol::{Message, MessageSegment};
use nethernet::session::{DetachedChannels, Session};
use tokio::sync::{Mutex, mpsc};
use webrtc::api::setting_engine::{SctpMaxMessageSize, SettingEngine};
use webrtc::api::{API, APIBuilder};
use webrtc::data::data_channel::DataChannel as DetachedDataChannel;
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::ice::network_type::NetworkType;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::peer_connection::configuration::RTCConfiguration;

/// Everything a NetherNet peer needs and the defaults do not give: detached
/// channels, and permission to send a full-size segment.
fn api() -> API {
    let mut setting_engine = SettingEngine::default();
    setting_engine.set_network_types(vec![NetworkType::Udp4]);
    setting_engine.set_ice_multicast_dns_mode(webrtc::ice::mdns::MulticastDnsMode::Disabled);
    setting_engine.detach_data_channels();
    setting_engine.set_sctp_max_message_size_can_send(SctpMaxMessageSize::Bounded(
        (MAX_MESSAGE_SIZE + 1) as u32,
    ));
    APIBuilder::new()
        .with_setting_engine(setting_engine)
        .build()
}

/// `webrtc` omits `a=max-message-size`, and without it the association settles on
/// 64 KiB regardless of the setting engine.
fn with_max_message_size(sdp: &str) -> String {
    assert!(
        !sdp.contains("a=max-message-size"),
        "webrtc-rs started emitting max-message-size; delete this helper"
    );
    format!("{sdp}a=max-message-size:{}\r\n", MAX_MESSAGE_SIZE + 1)
}

/// The two channels Bedrock opens, with the parameters go-nethernet matches on.
///
/// Returns a receiver for the offerer's own reliable channel, detached. It has to be
/// detached like the answerer's: with `detach_data_channels` set, `handle_open` does
/// not spawn the callback read loop, so an `on_message` handler on this side would
/// simply never fire — silently, which is the trap this whole file is about.
async fn open_bedrock_channels(
    offerer: &RTCPeerConnection,
) -> tokio::sync::oneshot::Receiver<Arc<DetachedDataChannel>> {
    let reliable = offerer
        .create_data_channel(
            RELIABLE_CHANNEL,
            Some(RTCDataChannelInit {
                ordered: Some(true),
                ..Default::default()
            }),
        )
        .await
        .expect("create the reliable channel");

    let (detached_tx, detached_rx) = tokio::sync::oneshot::channel();
    let detached_tx = Arc::new(Mutex::new(Some(detached_tx)));
    let opened = Arc::clone(&reliable);
    reliable.on_open(Box::new(move || {
        let detached_tx = Arc::clone(&detached_tx);
        let opened = Arc::clone(&opened);
        Box::pin(async move {
            let raw = opened.detach().await.expect("detach an open channel");
            if let Some(tx) = detached_tx.lock().await.take() {
                let _ = tx.send(raw);
            }
        })
    }));

    offerer
        .create_data_channel(
            UNRELIABLE_CHANNEL,
            Some(RTCDataChannelInit {
                max_retransmits: Some(0),
                ..Default::default()
            }),
        )
        .await
        .expect("create the unreliable channel");

    detached_rx
}

/// Bring up an association and hand back the answerer's `Session` plus the
/// offerer's reliable channel.
///
/// The answerer detaches from `on_open` rather than from `on_data_channel`: inside
/// the latter the channel is still `Connecting`, so `detach` returns
/// `ErrDetachBeforeOpened`.
async fn connected() -> (Session, Arc<DetachedDataChannel>) {
    let offerer = Arc::new(
        api()
            .new_peer_connection(RTCConfiguration::default())
            .await
            .expect("build the offerer"),
    );
    let answerer = Arc::new(
        api()
            .new_peer_connection(RTCConfiguration::default())
            .await
            .expect("build the answerer"),
    );

    let (detached_tx, mut detached_rx) =
        mpsc::unbounded_channel::<(String, Arc<DetachedDataChannel>)>();
    answerer.on_data_channel(Box::new(move |channel| {
        let detached_tx = detached_tx.clone();
        Box::pin(async move {
            let label = channel.label().to_string();
            let opened = Arc::clone(&channel);
            channel.on_open(Box::new(move || {
                let detached_tx = detached_tx.clone();
                let opened = Arc::clone(&opened);
                let label = label.clone();
                Box::pin(async move {
                    let raw = opened.detach().await.expect("detach an open channel");
                    let _ = detached_tx.send((label, raw));
                })
            }));
        })
    }));

    let peer_reliable = open_bedrock_channels(&offerer).await;

    let offer = offerer.create_offer(None).await.expect("create the offer");
    let mut gathered = offerer.gathering_complete_promise().await;
    offerer
        .set_local_description(offer)
        .await
        .expect("set the local offer");
    let _ = gathered.recv().await;

    let mut offer = offerer
        .local_description()
        .await
        .expect("a gathered local description");
    offer.sdp = with_max_message_size(&offer.sdp);
    answerer
        .set_remote_description(offer)
        .await
        .expect("set the remote offer");

    let answer = answerer
        .create_answer(None)
        .await
        .expect("create the answer");
    let mut gathered = answerer.gathering_complete_promise().await;
    answerer
        .set_local_description(answer)
        .await
        .expect("set the local answer");
    let _ = gathered.recv().await;

    let mut answer = answerer
        .local_description()
        .await
        .expect("a gathered local description");
    answer.sdp = with_max_message_size(&answer.sdp);
    offerer
        .set_remote_description(answer)
        .await
        .expect("set the remote answer");

    // Both channels, as go-nethernet's listener requires before a connection counts
    // as ready.
    let mut channels = std::collections::HashMap::new();
    for _ in 0..2 {
        let (label, raw) = tokio::time::timeout(Duration::from_secs(10), detached_rx.recv())
            .await
            .expect("both channels must open")
            .expect("the sender outlives the association");
        channels.insert(label, raw);
    }

    let session = Session::from_detached_channels(DetachedChannels::new(
        channels
            .remove(RELIABLE_CHANNEL)
            .expect("the reliable channel"),
        channels
            .remove(UNRELIABLE_CHANNEL)
            .expect("the unreliable channel"),
    ));

    let reliable = tokio::time::timeout(Duration::from_secs(10), peer_reliable)
        .await
        .expect("the offerer's channel must open")
        .expect("detach must succeed");

    // Keep the peer connections alive for the duration of the test; dropping them
    // tears the association down under the Session.
    LIVE.lock().await.push((offerer, answerer));

    (session, reliable)
}

/// Peer connections parked so the association outlives `connected()`.
static LIVE: Mutex<Vec<(Arc<RTCPeerConnection>, Arc<RTCPeerConnection>)>> =
    Mutex::const_new(vec![]);

async fn recv_within(session: &Session, within: Duration) -> Bytes {
    tokio::time::timeout(within, session.recv())
        .await
        .expect("a message must arrive")
        .expect("recv must not fail")
        .expect("the session must not be closed")
}

/// The baseline: one framed message across a real association.
#[tokio::test]
async fn a_single_segment_message_arrives_reassembled() {
    let (session, reliable) = connected().await;

    let payload = Bytes::from_static(b"\x06\xc1\x01\x00\x00\x08\x78");
    let framed = MessageSegment::new(0, payload.clone()).encode();
    reliable.write(&framed).await.expect("send one segment");

    assert_eq!(
        recv_within(&session, Duration::from_secs(10)).await,
        payload
    );
}

/// The test that justifies detaching.
///
/// 300 KiB is two segments, the first of them a full 262143 bytes — which is 262144
/// on the wire. A callback-driven receiver dies on it (`ErrShortBuffer`, then the
/// stream is closed), and an unraised sender never gets it out
/// (`ErrOutboundPacketTooLarge`). Both failures are invisible in the framing tests.
#[tokio::test]
async fn a_full_size_segment_survives_a_real_association() {
    let (session, reliable) = connected().await;

    let payload = Bytes::from((0..300 * 1024).map(|i| i as u8).collect::<Vec<u8>>());
    let segments = Message::split_into_segments(payload.clone()).expect("split 300 KiB");
    assert_eq!(segments.len(), 2, "300 KiB is two segments");
    assert_eq!(segments[0].data.len(), MAX_MESSAGE_SIZE);
    assert_eq!(segments[0].remaining_segments, 1);

    for segment in &segments {
        reliable
            .write(&segment.encode())
            .await
            .expect("a full-size segment must fit the association");
    }

    assert_eq!(
        recv_within(&session, Duration::from_secs(20)).await,
        payload,
        "every byte of both segments, in order"
    );
}

/// `Session::send` back over the detached channel, framing as it goes.
#[tokio::test]
async fn session_send_reaches_the_peer_with_a_zero_counter() {
    let (session, reliable) = connected().await;

    let payload = Bytes::from_static(b"a batch from the host");
    session.send(payload.clone()).await.expect("send a batch");

    let mut buf = vec![0u8; 1 + MAX_MESSAGE_SIZE];
    let (n, _) = tokio::time::timeout(
        Duration::from_secs(10),
        reliable.read_data_channel(&mut buf),
    )
    .await
    .expect("the peer must see the batch")
    .expect("read must not fail");

    assert_eq!(buf[0], 0, "a lone message carries a remaining count of 0");
    assert_eq!(
        &buf[1..n],
        &payload[..],
        "and the batch after it, unaltered"
    );
}

/// A large write followed immediately by `close` must still arrive.
///
/// This is the hazard `Session::close`'s flush exists for. Closing a data channel
/// resets its SCTP stream (RFC 6525) and `Stream::shutdown` sends that reset without
/// consulting `buffered_amount`, so anything still queued is discarded. Nothing errors
/// on either side: the writer saw `Ok` and the reader simply never sees the bytes.
///
/// 300 KiB is enough to still be in the send queue when `close` is called on the very
/// next line, which is exactly the shape of a host that writes a final packet and
/// hangs up.
#[tokio::test]
async fn a_write_followed_by_close_is_not_discarded() {
    let (session, reliable) = connected().await;

    let payload = Bytes::from((0..300 * 1024).map(|i| i as u8).collect::<Vec<u8>>());
    session
        .send(payload.clone())
        .await
        .expect("send a large batch");
    session.close().await.expect("close the session");

    // Reassembled by hand off the peer's own channel: the claim is that the bytes
    // left, not that our own reader saw them.
    let mut message = Message::new();
    let mut buf = vec![0u8; 1 + MAX_MESSAGE_SIZE];
    let mut received = None;
    for _ in 0..64 {
        let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_secs(2), reliable.read_data_channel(&mut buf))
                .await
        else {
            break;
        };
        if n == 0 {
            break;
        }
        let segment =
            MessageSegment::decode(Bytes::copy_from_slice(&buf[..n])).expect("decode a segment");
        if let Some(batch) = message.add_segment(segment).expect("reassemble") {
            received = Some(batch);
            break;
        }
    }

    assert_eq!(
        received.as_ref(),
        Some(&payload),
        "close discarded data that was still queued for the peer"
    );
}

/// A framing fault closes the session, as go-nethernet closes the Conn: once a
/// sequence is broken the message can never be completed, so carrying on would
/// deliver silently truncated data.
#[tokio::test]
async fn a_broken_segment_sequence_closes_the_session() {
    let (session, reliable) = connected().await;

    // Promise two more segments, then send a counter that does not decrement by one.
    for counter in [2u8, 0u8] {
        reliable
            .write(&MessageSegment::new(counter, Bytes::from_static(b"xx")).encode())
            .await
            .expect("send a segment");
    }

    let closed = tokio::time::timeout(Duration::from_secs(10), async {
        while !session.is_closed().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    assert!(closed.is_ok(), "the session must close on a sequence fault");
    assert!(
        session.recv().await.expect("recv must not fail").is_none(),
        "and recv must report closure rather than parking"
    );

    let mut buf = [0u8; 2];
    let (n, _) = tokio::time::timeout(
        Duration::from_secs(10),
        reliable.read_data_channel(&mut buf),
    )
    .await
    .expect("the peer must observe the session closing its channel")
    .expect("the peer read must complete cleanly");
    assert_eq!(n, 0, "a framing fault must reset the peer's stream");
}
