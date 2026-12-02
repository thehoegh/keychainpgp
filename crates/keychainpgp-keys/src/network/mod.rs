//! Network-based key discovery (WKD and keyserver).

mod http;
pub mod keyserver;
pub mod wkd;

pub use http::build_http_client;
