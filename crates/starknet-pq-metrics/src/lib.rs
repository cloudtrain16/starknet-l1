//! Measurement types the Starknet L1 processes share, without I/O and without a clock: the
//! caller measures and passes the value in.
//!
//! - [`histogram`]: a histogram of durations in fixed buckets, as a monitoring system reads
//!   one.

pub mod histogram;
