//! Recorder home, key files and the append-only log.

pub mod detail;
pub mod error;
pub mod error_log;
pub mod home;
pub mod inspect;
pub mod keys;
pub mod log;
pub mod state;

mod fs;
mod lock;
mod recovery;
mod segment;
mod writer;

#[cfg(test)]
mod log_tests;
#[cfg(test)]
mod testing;
