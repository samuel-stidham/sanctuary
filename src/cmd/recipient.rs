//! Reading the recipient a vault stores.
//!
//! The recipient is the one value a write verb needs, and it comes
//! from a file anyone with write access can edit. It is accepted only
//! in the exact form this program and the Go original write.

use crate::key::Recipient;
use crate::quote::quote;

/// The reason the age crate gives for sound bech32 of another type. A
/// unit test pins the text against the crate.
const WRONG_TYPE: &str = "incorrect HRP";

/// Parses a stored recipient, refusing anything but its canonical
/// text.
///
/// A vault both programs open must be accepted or refused by both. So
/// the text has to match what the parsed key prints. age 0.12 read an
/// upper-case recipient, and only that check refused it. age 0.13
/// refuses it while parsing. The check stays, in case a later release
/// reads more than one spelling again.
///
/// Sound bech32 of another type is refused the way the Go original
/// words it: `invalid type` and the type as written. The age crate
/// calls that an incorrect HRP, so that one reason is reworded here.
/// An upper-case copy and a post-quantum recipient both read that way.
/// The rewording covers a type the bech32 crate can read. That crate
/// refuses a type longer than 83 characters, and the Go original sets
/// no limit. A longer type keeps the age crate's own reason,
/// `invalid Bech32 encoding`. It is still refused.
pub fn parse_stored(stored: &str) -> Result<Recipient, String> {
    let malformed = |reason: &str| {
        format!(
            "stored recipient does not parse: malformed recipient {}: {reason}",
            quote(stored)
        )
    };

    // The type is the text before the last `1`, as it was written.
    let invalid_type = || {
        let kind = stored.rsplit_once('1').map_or(stored, |(kind, _)| kind);

        malformed(&format!("invalid type {}", quote(kind)))
    };

    let recipient: Recipient = stored.parse().map_err(|reason: &str| {
        if reason == WRONG_TYPE {
            invalid_type()
        } else {
            malformed(reason)
        }
    })?;

    if recipient.to_string() != stored {
        return Err(invalid_type());
    }

    Ok(recipient)
}

#[cfg(test)]
mod tests {
    use super::{Recipient, WRONG_TYPE, parse_stored};

    #[test]
    fn only_the_canonical_text_is_accepted() {
        let recipient = crate::key::generate().to_public().to_string();

        assert_eq!(
            parse_stored(&recipient).expect("canonical").to_string(),
            recipient
        );

        let upper = recipient.to_uppercase();

        assert_eq!(
            parse_stored(&upper).expect_err("upper case"),
            format!(
                "stored recipient does not parse: malformed recipient \"{upper}\": invalid type \
                 \"AGE\""
            )
        );

        for edited in [
            String::new(),
            "not-a-recipient".to_owned(),
            "age1qqqq".to_owned(),
            format!("{recipient} "),
            format!("A{}", &recipient[1..]),
            "AGE-SECRET-KEY-1FAKE".to_owned(),
        ] {
            let refused = parse_stored(&edited).expect_err("an edited recipient");

            assert!(
                refused.starts_with(&format!(
                    "stored recipient does not parse: malformed recipient {}: ",
                    crate::quote::quote(&edited)
                )),
                "{refused}"
            );
        }
    }

    // A post-quantum recipient is sound bech32 of another type. The Go
    // original names that type, and so does this.
    #[test]
    fn a_post_quantum_recipient_is_named_by_its_type() {
        let post_quantum = age::pq::Identity::generate().to_public().to_string();

        assert_eq!(
            parse_stored(&post_quantum).expect_err("post-quantum"),
            format!(
                "stored recipient does not parse: malformed recipient \"{post_quantum}\": invalid \
                 type \"age1pq\""
            )
        );
    }

    // The rewording matches on the age crate's own reason text. A crate
    // that rewords it fails here, before the two programs drift apart.
    #[test]
    fn the_age_crate_words_a_wrong_type_as_pinned() {
        let post_quantum = age::pq::Identity::generate().to_public().to_string();
        let upper = crate::key::generate()
            .to_public()
            .to_string()
            .to_uppercase();

        for stored in [&upper, &post_quantum] {
            assert_eq!(
                stored.parse::<Recipient>().expect_err("another type"),
                WRONG_TYPE
            );
        }

        // The crate gives that reason only for sound bech32. A broken
        // checksum is reported first, as in the Go original.
        let last = if post_quantum.ends_with('q') {
            'p'
        } else {
            'q'
        };
        let broken = format!("{}{last}", &post_quantum[..post_quantum.len() - 1]);

        assert_ne!(
            broken.parse::<Recipient>().expect_err("a broken checksum"),
            WRONG_TYPE
        );
    }
}
