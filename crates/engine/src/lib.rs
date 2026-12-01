//! Движок FerrumFlash: один проход чтения, SHA-256 по публичным базам и собственная эвристика.

pub mod analyze;
pub mod disk;
pub mod feeds;
pub mod hashdb;
pub mod heur;
pub mod paths;
pub mod pe;
pub mod quarantine;
pub mod scan;
pub mod secret;
pub mod trust;
pub mod watch;

pub use analyze::{Detection, Engine, Mode, Severity};
