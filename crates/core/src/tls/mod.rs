//! Probing which TLS key-exchange group a server negotiates.
//!
//! Build a probe with [`ClientHello`], send it, and read the answer with
//! [`parse_server_response`]. No cryptography is involved: the probe offers
//! groups without key shares, so the server names its choice in a
//! `HelloRetryRequest`. See the [`hello`] module for why that works.

mod group;
pub mod hello;
mod response;

pub use group::NamedGroup;
pub use hello::{ClientHello, MAX_CLIENT_HELLO_LEN};
pub use response::{ParseError, ServerResponse, parse_server_response};
