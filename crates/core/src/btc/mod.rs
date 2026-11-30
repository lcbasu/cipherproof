//! Is a Bitcoin address exposed to a future quantum computer?
//!
//! [`parse_address`] validates an address offline. [`assess`] turns its
//! type, plus optional history from [`parse_esplora_stats`], into a
//! [`Verdict`](crate::Verdict). Nothing here ever handles a private key or
//! a seed, and nothing touches the network.

mod address;
mod esplora;
mod exposure;

pub use address::{Address, AddressError, AddressKind, Network, parse_address};
pub use esplora::{StatsError, parse_esplora_stats};
pub use exposure::{AddressStats, Assessment, Exposure, assess};
