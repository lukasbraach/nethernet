use crate::error::{NethernetError, Result};
use crate::protocol::constants::{MAX_MESSAGE_SIZE, MAX_SEGMENTS};
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// Message segment
/// First byte contains segment count, remainder contains data
#[derive(Debug, Clone)]
pub struct MessageSegment {
    /// Remaining segment count (0 = last segment)
    pub remaining_segments: u8,
    /// Segment data
    pub data: Bytes,
}

impl MessageSegment {
    /// Creates a [`MessageSegment`] with the given remaining segment count and payload.
    pub fn new(remaining_segments: u8, data: Bytes) -> Self {
        Self {
            remaining_segments,
            data,
        }
    }

    /// Serialize the segment into a byte buffer where the first byte is the remaining segment count and the rest is the payload.
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(1 + self.data.len());
        buf.put_u8(self.remaining_segments);
        buf.extend_from_slice(&self.data);
        buf.freeze()
    }

    /// Decode a MessageSegment from bytes.
    ///
    /// This is zero-copy as the input `Bytes` is used for the payload.
    /// Minimum length is 2 bytes (1 for segment count + at least 1 for data) to match go-nethernet.
    pub fn decode(mut data: Bytes) -> Result<Self> {
        if data.len() < 2 {
            return Err(NethernetError::MessageParse(format!(
                "Message too short, expected at least 2 bytes, got {}",
                data.len()
            )));
        }

        let remaining_segments = data[0];
        data.advance(1);
        Ok(Self {
            remaining_segments,
            data,
        })
    }
}

/// Complete message - data assembled from segments
#[derive(Debug, Clone)]
pub struct Message {
    /// The remaining-segment counter carried by the last segment received.
    ///
    /// Held as the counter itself rather than as a total, mirroring go-nethernet's
    /// `dataChannel.segments`. A total cannot be represented: the first segment of
    /// a maximum-length message carries 255, and `255 + 1` does not fit in a `u8`.
    /// Because a message is delivered and the buffer reset the moment the counter
    /// reaches zero, `promised > 0` means exactly "mid-message".
    promised: u8,
    /// Assembled data
    data: BytesMut,
}

impl Message {
    /// Creates a new, empty Message ready to receive segments.
    ///
    /// The returned Message is initialized to expect no segments and has an empty internal buffer.
    pub fn new() -> Self {
        Self {
            promised: 0,
            data: BytesMut::new(),
        }
    }

    /// Adds a segment to the current message accumulator and returns the complete message when assembly finishes.
    ///
    /// This validates segment sequencing, appends the segment payload to the internal buffer, and resets internal state when a complete message is produced. If a segment is out of the expected order the accumulator is cleared and a `MessageParse` error is returned.
    pub fn add_segment(&mut self, segment: MessageSegment) -> Result<Option<Bytes>> {
        // Check segment order. Mid-message the counter must decrement by exactly
        // one; on a fresh Message any counter is acceptable, which matches
        // go-nethernet (it cannot tell a first segment from a resynchronised one
        // either).
        if self.promised > 0 && self.promised - 1 != segment.remaining_segments {
            let expected = self.promised - 1;
            // Reset state before returning error to keep Message instance safe for reuse
            self.data.clear();
            self.promised = 0;
            return Err(NethernetError::MessageParse(format!(
                "Invalid segment sequence: expected {}, got {}",
                expected, segment.remaining_segments
            )));
        }
        self.promised = segment.remaining_segments;

        // Add data.
        //
        // Deliberately without pre-allocating for the segments still promised.
        // `remaining_segments` is remote input, so sizing the buffer from it lets a
        // single two-byte message claiming 254 more can reserve
        // `255 * MAX_MESSAGE_SIZE` on demand, as often as the peer likes.
        // go-nethernet dropped
        // the same optimisation for the same reason ("Previously, message.data was
        // pre-allocated for all possible segments. Since most messages are smaller
        // than 256KB and don't require fragmentation, we no longer need to
        // pre-allocate a large buffer."), and `BytesMut` amortises growth anyway.
        self.data.put(segment.data);

        // Return message if this is the last segment
        if self.promised > 0 {
            Ok(None)
        } else {
            Ok(Some(self.data.split().freeze()))
        }
    }

    /// Splits a byte buffer into protocol-sized message segments.
    ///
    /// For inputs shorter than or equal to MAX_MESSAGE_SIZE this returns a single
    /// segment with `remaining_segments` equal to 0. For longer inputs the data
    /// is chunked into segments of at most MAX_MESSAGE_SIZE bytes; the first
    /// returned segment has `remaining_segments = segment_count - 1` and the last
    /// has `remaining_segments = 0`.
    #[inline(always)]
    pub fn split_into_segments(data: Bytes) -> Result<Vec<MessageSegment>> {
        let len = data.len();

        if len <= MAX_MESSAGE_SIZE {
            // Optimize for the common single-segment case to avoid div_ceil overhead
            // and use direct Vec construction to avoid potential macro overhead.
            let segments = vec![MessageSegment::new(0, data)];
            return Ok(segments);
        }

        let segment_count = len.div_ceil(MAX_MESSAGE_SIZE);

        if segment_count > MAX_SEGMENTS {
            return Err(NethernetError::MessageTooLarge(len));
        }

        // PRE-ALLOC
        let mut segments = Vec::with_capacity(segment_count);

        // The counter is kept as a `usize` and narrowed per segment. Counting down
        // in a `u8` cannot express the 256-segment case at all: `256 as u8` is 0,
        // and the first decrement underflows.
        let mut rest = data;
        let mut remaining = segment_count - 1;

        while !rest.is_empty() {
            let chunk = rest.split_to(rest.len().min(MAX_MESSAGE_SIZE));
            let counter =
                u8::try_from(remaining).expect("MAX_SEGMENTS bounds the counter to u8::MAX");
            segments.push(MessageSegment::new(counter, chunk));
            remaining = remaining.saturating_sub(1);
        }

        debug_assert_eq!(segments.len(), segment_count);
        debug_assert_eq!(segments.last().map(|s| s.remaining_segments), Some(0));

        Ok(segments)
    }
}

impl Default for Message {
    /// Creates a new [`Message`] initialized for assembling messages.
    ///
    /// # Returns
    ///
    /// A [`Message`] with an empty buffer and no expected segments.
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_single_segment() {
        let data = Bytes::from("Hello, World!");
        let segments = Message::split_into_segments(data.clone()).unwrap();

        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].remaining_segments, 0);
        assert_eq!(segments[0].data, data);
    }

    /// 256 segments is legal; 257 is not.
    ///
    /// The counter counts down from `segment_count - 1`, so the ceiling is
    /// `u8::MAX + 1` and the old `> 255` check refused the largest legal message.
    /// Buying that boundary costs 64 MiB of zeroed pages per case, which is the
    /// only way to reach it — the size is the input `split_into_segments` keys on.
    #[test]
    fn test_the_segment_ceiling_is_256_not_255() {
        assert_eq!(MAX_MESSAGE_SIZE, 256 * 1024 - 1);
        assert_eq!(MAX_SEGMENTS, 256);

        let largest = MAX_MESSAGE_SIZE * MAX_SEGMENTS;

        let segments = Message::split_into_segments(Bytes::from(vec![0u8; largest]))
            .expect("256 segments is the maximum go-nethernet sends, not one over it");
        assert_eq!(segments.len(), MAX_SEGMENTS);
        assert_eq!(
            segments[0].remaining_segments,
            u8::MAX,
            "the first of 256 segments promises 255 more"
        );
        assert_eq!(segments[MAX_SEGMENTS - 1].remaining_segments, 0);
        assert_eq!(segments[0].encode().len(), 256 * 1024);
        drop(segments);

        assert!(
            matches!(
                Message::split_into_segments(Bytes::from(vec![0u8; largest + 1])),
                Err(NethernetError::MessageTooLarge(_))
            ),
            "one byte past 256 segments has no representable counter"
        );
    }

    #[test]
    fn test_multiple_segments() {
        let data = Bytes::from(vec![0u8; MAX_MESSAGE_SIZE * 2 + 100]);
        let segments = Message::split_into_segments(data.clone()).unwrap();

        assert_eq!(segments.len(), 3);
        assert_eq!(segments[0].remaining_segments, 2);
        assert_eq!(segments[1].remaining_segments, 1);
        assert_eq!(segments[2].remaining_segments, 0);
    }

    /// A message split into the maximum 256 segments must reassemble.
    ///
    /// Its first segment carries a remaining-counter of 255, which is the largest
    /// legal value and the one that used to panic in debug builds (`255 + 1` on a
    /// `u8`) and silently zero the sequencing state in release builds. Uses
    /// one-byte payloads so the test costs 256 bytes rather than 64 MiB — the
    /// counter is what is under test, not the chunk size.
    #[test]
    fn test_reassembly_of_the_maximum_segment_count() {
        let mut message = Message::new();

        for remaining in (0..=255u8).rev() {
            let segment = MessageSegment::new(remaining, Bytes::from(vec![remaining]));
            match message.add_segment(segment).unwrap() {
                None => assert_ne!(remaining, 0, "only the last segment completes a message"),
                Some(data) => {
                    assert_eq!(remaining, 0, "completed early");
                    assert_eq!(data.len(), 256, "every segment's bytes must be kept");
                    assert_eq!(data[0], 255, "and kept in arrival order");
                    assert_eq!(data[255], 0);
                }
            }
        }
    }

    #[test]
    fn test_maximum_counter_still_enforces_sequence() {
        let mut message = Message::new();
        message
            .add_segment(MessageSegment::new(255, Bytes::from_static(b"a")))
            .unwrap();

        let result = message.add_segment(MessageSegment::new(253, Bytes::from_static(b"b")));
        assert!(matches!(result, Err(NethernetError::MessageParse(_))));
    }

    #[test]
    fn test_reassembly() {
        let original_data = Bytes::from(vec![1u8; MAX_MESSAGE_SIZE * 2 + 100]);
        let segments = Message::split_into_segments(original_data.clone()).unwrap();

        let mut message = Message::new();
        for (i, segment) in segments.iter().enumerate() {
            let result = message.add_segment(segment.clone()).unwrap();
            if i < segments.len() - 1 {
                assert!(result.is_none());
            } else {
                assert!(result.is_some());
                assert_eq!(result.unwrap(), original_data);
            }
        }
    }

    #[test]
    fn test_out_of_order_segments_error() {
        // Create multiple segments from a large data
        let data = Bytes::from(vec![42u8; MAX_MESSAGE_SIZE * 2 + 100]);
        let segments = Message::split_into_segments(data.clone()).unwrap();

        // Should have at least 3 segments
        assert!(segments.len() >= 3);

        let mut message = Message::new();

        // Add segment 1 (middle segment) first - this should succeed
        // because it's the first segment being added and sets expected_segments
        let result = message.add_segment(segments[1].clone());
        assert!(result.is_ok());
        assert!(result.unwrap().is_none()); // Not complete yet

        // Now try to add segment 0 (earlier segment with higher remaining_segments)
        // This should fail because we expect the next segment in sequence
        let result = message.add_segment(segments[0].clone());
        assert!(result.is_err());

        // Verify it's the right error type
        if let Err(NethernetError::MessageParse(msg)) = result {
            assert!(msg.contains("Invalid segment sequence"));
        } else {
            panic!("Expected MessageParse error for out-of-order segment");
        }
    }

    /// The buffer must grow with the bytes that arrived, never with the count the
    /// peer *claimed*.
    ///
    /// The counter is remote input. A reassembler that sizes its buffer from it
    /// hands any peer on the LAN a memory amplifier: two bytes in, up to
    /// `255 * MAX_MESSAGE_SIZE` committed, as often as it likes.
    #[test]
    fn test_allocation_does_not_follow_the_peers_claim() {
        let segment_data = Bytes::from(vec![0u8; 100]);
        let mut message = Message::new();

        // 254 avoids the old u8 overflow while still requesting a 255-segment reserve.
        message
            .add_segment(MessageSegment::new(254, segment_data))
            .unwrap();

        let capacity = message.data.capacity();
        assert!(
            capacity >= 100,
            "the 100 bytes that actually arrived must be held, got {capacity}"
        );
        assert!(
            capacity < MAX_MESSAGE_SIZE,
            "capacity {capacity} tracks the peer's claim rather than the data received"
        );
    }
}
