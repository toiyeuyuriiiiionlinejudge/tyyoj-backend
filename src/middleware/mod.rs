//! Axum tower/route middleware layers (error logging + role shaping, Redis sliding-window rate limiting).

pub mod error_logger;
pub mod rate_limit;
