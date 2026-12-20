//! Conformance suite: the behavior sanctuary must share with the Go
//! original, pinned at the one surface both implementations expose.
//!
//! Each test names the Go test it ports. Run the suite against the Go
//! binary to prove the expectations are the reference behavior, and
//! against this crate's binary to prove the port matches:
//!
//! ```sh
//! make test-oracle   # the Go reference
//! cargo test         # the Rust port
//! ```
//!
//! `tests/PARITY.md` maps every Go test to its counterpart here, or
//! records why it has none at this surface.
//!
//! The `interop` module ports no Go test. It drives both binaries
//! against one vault, each in turn, so it needs the Go binary beside
//! this crate's own. It runs under `make test-oracle`. Under plain
//! `cargo test` there is no Go binary to pair with. Each of its tests
//! returns at once and checks nothing, and cargo still counts it as
//! passed. The note each one prints shows with `--nocapture`.

mod support;

mod cli;
mod envelope;
mod envname;
mod exec;
mod identity;
mod init;
mod interop;
mod lifecycle;
mod locks;
mod logging;
mod migrate;
mod plaintext;
mod prompt;
mod rekey;
mod reveal;
mod store;
mod tamper;
mod vault;
