//! Circuit gadgets on the stwo circuit library: what a proof about signatures is built from.
//!
//! Block producers verify transaction signatures natively, so nothing in the protocol proves
//! them today. These gadgets are kept for the proofs that may come back outside the critical
//! path (compressing the signatures of old blocks, fast sync).
//!
//! - `byte_wires`: byte, word and bit gadgets, and BLAKE2s hashing of bytes.
//! - `slh_circuit`: SLH-BLAKE2s-128s verification in the circuit.

pub mod byte_wires;
pub mod slh_circuit;
