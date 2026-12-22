//! NetDIFT — Deterministic network-layer Dynamic Information Flow Tracking (DIFT)
//! and monotonic capability-attenuation gateway for AI agents.

pub mod backend;
pub mod bench;
pub mod demo;
pub mod dns;
mod dns_forward;
pub mod evaluator;
pub mod lattice;
pub mod otlp;
pub mod policy;
pub mod provenance;
pub mod proxy;
pub mod report;
pub mod store;
mod tls;
#[cfg(not(feature = "fuzzing"))]
mod tunnel;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod tunnel;
pub mod yamlmini;
