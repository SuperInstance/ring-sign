//! Ring signature library.
//!
//! Provides spontaneous anonymous group signatures, linkable variants,
//! key-image based tracing, and ring formation utilities.

pub mod hash;
pub mod link;
pub mod ring;
pub mod sign;
pub mod trace;
pub mod verify;

pub use ring::Ring;
pub use sign::{RingSignature, RingSigner};
pub use link::{LinkTracker, LinkResult};
pub use trace::{trace_signature, detect_double_signing};
