//! The X25519 key items sanctuary takes from the age crate.
//!
//! age 0.13.0 deprecates both items here, because X25519 keys are not
//! post-quantum. sanctuary keeps them. The key type is part of the vault
//! and identity formats shared with safetybox. Changing it is a format
//! change. The allowance sits on these two items alone, so every other
//! deprecation still fails the lint.

/// The recipient a vault stores and every value is sealed to.
#[allow(deprecated)]
pub type Recipient = age::x25519::Recipient;

/// Generates a new X25519 key.
#[allow(deprecated)]
pub fn generate() -> age::x25519::Identity {
    age::x25519::Identity::generate()
}
