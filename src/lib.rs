//! Copy selected Chromium cookies into Diting sessions.
//!
//! The library is split into a small Chromium/CDP exporter, a Diting HTTP
//! client, and an orchestration layer used by both the CLI and the MCP server.

pub mod banner;
pub mod browser;
pub mod cdp;
pub mod config;
pub mod cookie;
pub mod diting;
pub mod domain;
pub mod embedded;
pub mod firefox;
pub mod mcp;
pub mod paths;
#[cfg(feature = "remote-sync")]
pub mod peers;
#[cfg(feature = "pq-backup")]
pub mod pq_backup;
#[cfg(feature = "pq-backup")]
pub mod pq_backup_store;
pub mod profile;
pub mod proxy;
#[cfg(feature = "remote-sync")]
pub mod remote_proto;
pub mod safari;
#[cfg(feature = "remote-sync")]
pub mod ssh_transport;
pub mod sync;
pub mod target_chromium;
pub mod target_firefox;
#[cfg(feature = "remote-sync")]
pub mod vault;

/// Default Diting HTTP endpoint.
pub const DEFAULT_DITING_URL: &str = "http://127.0.0.1:8089";
