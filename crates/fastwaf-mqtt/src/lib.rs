//! Sans-I/O MQTT 3.1.1 (protocol level 4) and MQTT 5 (level 5) for the FastWAF Gateway
//! (L4 gateway contract §4.1).
//!
//! - [`Decoder`]: incremental frame decoder. It checks the fixed header and the declared length
//!   against the current cap before it asks for more bytes, and never allocates beyond the
//!   declared frame length plus a constant (GW-5, GW-8).
//! - [`encode`]: the encoder for the frames the session writes itself.
//! - [`Session`]: the per-connection state machine (pre-auth state, topic aliases per
//!   direction, packet-id tracking, QoS-consistent deny, keep-alive at 1.5×, goodbye). It
//!   never returns bytes of a frame it did not accept (GW-4, GW-7).
//!
//! The crate does no I/O and depends only on `bytes` and `thiserror` (GW-6). The host (the
//! gateway proxy) judges each [`Subject`] through its [`Judge`] and writes the [`Action`]s.
//!
//! Track A of the gateway spike owns this crate; track 0 froze its public API.

mod codec;
mod error;
mod packet;
mod session;
mod types;

pub use codec::{Decoded, Decoder, encode};
pub use error::MqttError;
pub use packet::{
    Auth, ConnAck, Connect, Disconnect, Frame, Packet, Properties, PubResp, Publish, SubAck,
    Subscribe, SubscriptionFilter, SubscriptionOptions, UnsubAck, Unsubscribe, Will,
};
pub use session::{
    Action, Actions, CloseReason, Judge, Session, SessionView, Subject, Verdict, WillView,
};
pub use types::{Direction, Limits, MAX_REMAINING_LENGTH, MqttStr, QoS, Version};
