//! End-to-end encrypted Circles (spec `docs/superpowers/specs/2026-11-07-e2ee-circles-design.md`).
//!
//! `story` seals pictures that stop opening within a day, once the service destroys its
//! half of the key.
//! `records` holds the serde wire forms matching the `blue.catbird.circle.*` lexicons.

pub mod error;
pub mod keys;
pub mod post;
pub mod records;
pub mod story;
