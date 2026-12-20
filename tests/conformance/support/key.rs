//! The two X25519 items age 0.13.0 deprecates. `src/key.rs` says why
//! they stay.

#[allow(deprecated)]
pub type Recipient = age::x25519::Recipient;

#[allow(deprecated)]
pub fn generate() -> age::x25519::Identity {
    age::x25519::Identity::generate()
}
