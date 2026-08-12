//! Constants for the NetherNet discovery protocol.

/// Default UDP port used for LAN discovery.
/// Servers should listen for RequestPackets on this port.
pub const LAN_DISCOVERY_PORT: u16 = 7551;

/// Packet IDs
pub const ID_REQUEST_PACKET: u16 = 0;
pub const ID_RESPONSE_PACKET: u16 = 1;
pub const ID_MESSAGE_PACKET: u16 = 2;

/// Maximum payload size for a single message segment, in bytes.
///
/// 256 KiB minus the one byte of remaining-segment counter that is prefixed to
/// every segment, which is where the `a=max-message-size:262144` in vanilla's SDP
/// comes from.
///
/// Not 10000. go-nethernet's doc comments on `Conn.Send` and `Conn.Write` say the
/// data is split "if it exceeds 10000 bytes", but the constant those sentences
/// describe is `maxMessageSize = 262143`. The prose is stale and the constant is
/// authoritative; transcribing the prose produces a peer that over-segments every
/// batch between 10 KB and 256 KB. That is legal — a conforming receiver
/// reassembles any chunk size — so it interoperates while being wrong, which is
/// why it survived.
pub const MAX_MESSAGE_SIZE: usize = 262143;

/// Maximum number of segments one message may be split into.
///
/// The remaining-segment counter is a `u8` that counts down to zero, so the first
/// segment of the longest legal message carries `u8::MAX` and there are 256
/// segments in total — not 255. go-nethernet spells this `maxSegments =
/// math.MaxUint8 + 1`.
pub const MAX_SEGMENTS: usize = u8::MAX as usize + 1;

/// Maximum allowed size for general byte arrays to prevent OOM attacks.
/// 16 MB is a reasonable upper limit for most protocol use cases.
pub const MAX_BYTES: usize = 16 * 1024 * 1024; // 16 MB

/// Packet header size (in bytes)
/// PacketID (2) + SenderID (8) + Padding (8) = 18 bytes
pub const HEADER_SIZE: usize = 18;

pub const RELIABLE_CHANNEL: &str = "ReliableDataChannel";
pub const UNRELIABLE_CHANNEL: &str = "UnreliableDataChannel";

/// Default capacity for the bounded packet channel in sessions.
/// This prevents unbounded memory growth while allowing for bursts of incoming packets.
pub const DEFAULT_PACKET_CHANNEL_CAPACITY: usize = 1024;
