//! Both programs on one vault. Every other module drives one binary per
//! run. This one pairs the Go reference with the Rust port on a single
//! vault and identity. Each must read what the other wrote, and change
//! it without harm to the other.
//!
//! The tests port no Go test. Most pin a check that `PORTING.md`
//! records as done by hand. Two have no such record: the test of
//! values at age's chunk boundary, and the test of rows after a read.
//! Each runs in both orders: the reference first and the port second,
//! then the reverse.
//!
//! "The same" has one meaning here. For a result, both programs exit 0
//! and print the same bytes on stdout. For a refusal, both exit 1 with
//! a message the suite pins in `support::msg`. `tests/PARITY.md` lists
//! what the two word differently, and nothing here compares those.

use std::fs;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rusqlite::types::Value as Cell;
use serde_json::Value;

use crate::support::envelope::{self, Frame};
use crate::support::{
    Fixture, Run, VALUE_ONE, VALUE_THREE, VALUE_TWO, arg, bin, is_reference, key, load_identity,
    mkdir, mode_of, msg, sibling,
};

/// A value that is not UTF-8. It is as fake as the text values.
const NOT_TEXT: &[u8] = b"fake-bytes-\xff\xfe\xfa-not-real";

/// The passphrase `passwd` moves the identity to.
const NEXT_PASSPHRASE: &str = "fake-next-passphrase-not-real";

/// An expiry far ahead, in the form both programs store.
const LATER: &str = "2099-06-07T08:09:10Z";

/// age encrypts a payload in chunks of this many plaintext bytes.
const CHUNK: usize = 64 * 1024;

/// Every encrypted chunk ends with an authentication tag of this size.
const TAG: usize = 16;

/// The payload opens with a nonce of this size, ahead of the chunks.
const NONCE: usize = 16;

/// One of the two programs that share a vault.
struct Program {
    name: &'static str,
    path: PathBuf,
}

/// Runs `scenario` once for each order of the two programs. The Go
/// reference goes first and the Rust port second, then the reverse.
///
/// The pair exists only when the binary under test is the Go reference.
/// Cargo always builds the port for this suite, so `make test-oracle`
/// has both. Plain `cargo test` has the port alone, so the scenario
/// never runs. The test returns at once and checks nothing, and cargo
/// still counts it as passed. The note printed here shows with
/// `--nocapture`. Every test in this module goes through here.
fn in_both_orders(scenario: impl Fn(&Program, &Program)) {
    if !is_reference() {
        eprintln!(
            "interop needs the Go reference beside the Rust port, skipping: run `make test-oracle`"
        );

        return;
    }

    let reference = Program {
        name: "safetybox",
        path: bin(),
    };
    let port = Program {
        name: "sanctuary",
        path: PathBuf::from(env!("CARGO_BIN_EXE_sanctuary")),
    };

    for (first, second) in [(&reference, &port), (&port, &reference)] {
        // Cargo shows this for a failed test only. It says which order
        // failed.
        eprintln!(
            "interop order: {} first, {} second",
            first.name, second.name
        );

        scenario(first, second);
    }
}

/// One vault and one identity that both programs use in turn. Every
/// run goes through the fixture's sandbox, whichever program it is.
struct Shared {
    fixture: Fixture,
}

impl Shared {
    /// A vault and identity made by a real `init` of `owner`.
    #[track_caller]
    fn init(owner: &Program) -> Self {
        let shared = Self {
            fixture: Fixture::empty(),
        };

        shared.ok(owner, "", &["init"]);

        shared
    }

    fn run(&self, program: &Program, stdin: impl AsRef<[u8]>, args: &[&str]) -> Run {
        // Cargo shows this for a failed test only: the commands that led
        // to the failure, in order.
        eprintln!("  {} {}", program.name, args.join(" "));

        crate::support::run(self.fixture.command_as(&program.path, args), stdin)
    }

    #[track_caller]
    fn ok(&self, program: &Program, stdin: impl AsRef<[u8]>, args: &[&str]) -> Run {
        self.run(program, stdin, args).assert_ok()
    }

    #[track_caller]
    fn fail(&self, program: &Program, stdin: impl AsRef<[u8]>, args: &[&str]) -> Run {
        self.run(program, stdin, args).assert_fails()
    }

    /// Stores `value` under `name` as `program`, the way `echo value |
    /// safetybox set` does, trailing newline included.
    #[track_caller]
    fn set(&self, program: &Program, name: &str, value: impl AsRef<[u8]>, flags: &[&str]) -> Run {
        let mut args = vec!["set", name];
        args.extend_from_slice(flags);

        self.ok(program, [value.as_ref(), b"\n"].concat(), &args)
    }

    /// Runs one read as each program. Both must exit 0 and print the
    /// same bytes. Returns the run of `second`.
    #[track_caller]
    fn same(&self, first: &Program, second: &Program, args: &[&str]) -> Run {
        let ours = self.ok(first, "", args);
        let theirs = self.ok(second, "", args);

        // The harness keeps output as text and turns a byte that is not
        // UTF-8 into U+FFFD. No name or value here holds that character,
        // so its absence proves the text is the bytes that were printed.
        for (program, run) in [(first, &ours), (second, &theirs)] {
            assert!(
                !run.stdout.contains('\u{fffd}'),
                "{} printed bytes that are not UTF-8 for {args:?}",
                program.name
            );
        }

        assert_same_output(first, &ours.stdout, second, &theirs.stdout, args);

        theirs
    }

    /// Runs one command as each program. Both must refuse it with exit
    /// 1, print no result, and carry `needle` in the message.
    #[track_caller]
    fn both_refuse(&self, first: &Program, second: &Program, args: &[&str], needle: &str) {
        for program in [first, second] {
            let refused = self.fail(program, "", args).assert_stderr(needle);

            assert!(
                refused.stdout.is_empty(),
                "{} printed a result beside its refusal: {}",
                program.name,
                refused.stdout
            );
        }
    }
}

/// Asserts two programs printed the same thing for `args`. A value can
/// be large, so the message shows a short excerpt of each output from
/// shortly before the first difference.
#[track_caller]
fn assert_same_output(first: &Program, ours: &str, second: &Program, theirs: &str, args: &[&str]) {
    if ours == theirs {
        return;
    }

    let shared = ours
        .chars()
        .zip(theirs.chars())
        .take_while(|(left, right)| left == right)
        .count();

    let excerpt = |text: &str| -> String {
        text.chars()
            .skip(shared.saturating_sub(40))
            .take(200)
            .collect()
    };

    panic!(
        "{} and {} must print the same bytes for {args:?}, and differ at character {shared}\n\
         {}: {:?}\n{}: {:?}",
        first.name,
        second.name,
        first.name,
        excerpt(ours),
        second.name,
        excerpt(theirs)
    );
}

/// Every table of the vault with every row, the schema included.
type Dump = Vec<(String, Vec<Vec<Cell>>)>;

/// Reads the whole vault through the suite's own SQLite.
fn dump(vault: &Shared) -> Dump {
    let db = vault.fixture.db();

    let mut names = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .expect("prepare the table scan");

    let mut tables: Vec<String> = names
        .query_map([], |row| row.get(0))
        .expect("scan the tables")
        .collect::<Result<_, _>>()
        .expect("read the table names");

    // The schema is rows too, in a table of its own.
    tables.push("sqlite_master".to_owned());

    tables
        .into_iter()
        .map(|table| {
            let mut statement = db
                .prepare(&format!("SELECT * FROM \"{table}\" ORDER BY rowid"))
                .expect("prepare a table dump");

            let width = statement.column_count();

            let rows = statement
                .query_map([], |row| (0..width).map(|column| row.get(column)).collect())
                .expect("dump a table")
                .collect::<Result<_, _>>()
                .expect("read a row");

            (table, rows)
        })
        .collect()
}

/// The dump with every envelope emptied. A verb that re-seals values
/// may change the envelopes and nothing else.
fn blanked(mut dump: Dump) -> Dump {
    for cell in dump
        .iter_mut()
        .flat_map(|(_, rows)| rows.iter_mut().flatten())
    {
        if let Cell::Blob(bytes) = cell {
            bytes.clear();
        }
    }

    dump
}

/// Asserts two dumps hold the same rows. The message names the table
/// and the row, and leaves out the bytes of the row.
#[track_caller]
fn assert_same_rows(before: &Dump, after: &Dump, event: &str) {
    let tables =
        |dump: &Dump| -> Vec<String> { dump.iter().map(|(table, _)| table.clone()).collect() };

    assert_eq!(
        tables(before),
        tables(after),
        "the set of tables changed after {event}"
    );

    for ((table, was), (_, is)) in before.iter().zip(after) {
        assert!(
            was == is,
            "table {table} changed after {event}: {} rows before, {} after, first changed row {:?}",
            was.len(),
            is.len(),
            was.iter().zip(is).position(|(old, new)| old != new)
        );
    }
}

/// Asserts the vault holds exactly the rows of `before`.
#[track_caller]
fn assert_unchanged(vault: &Shared, before: &Dump, event: &str) {
    assert_same_rows(before, &dump(vault), event);
}

/// Asserts no half-written identity sits beside the real one.
#[track_caller]
fn assert_no_leftover_identity(vault: &Shared) {
    for suffix in [".new", ".tmp"] {
        assert!(
            !sibling(&vault.fixture.identity, suffix).exists(),
            "a {suffix} sibling of the identity was left behind"
        );
    }
}

/// One revealed secret: its name, its version, and the bytes of its
/// value.
type Revealed = (String, i64, Vec<u8>);

/// Reads a batch reveal. A value that is not UTF-8 arrives as base64
/// and is decoded here, so every value compares as bytes.
#[track_caller]
fn revealed(run: &Run) -> Vec<Revealed> {
    run.json_array()
        .iter()
        .map(|entry| {
            let text = entry["value"].as_str().expect("a revealed value");

            let value = match entry.get("encoding") {
                None => text.as_bytes().to_vec(),
                Some(encoding) => {
                    assert_eq!(encoding, "base64");

                    STANDARD.decode(text).expect("standard base64")
                }
            };

            (
                entry["name"].as_str().expect("a name").to_owned(),
                entry["version"].as_i64().expect("a version"),
                value,
            )
        })
        .collect()
}

/// What a test stored, in the shape [`revealed`] returns.
fn stored(entries: &[(&str, i64, &[u8])]) -> Vec<Revealed> {
    entries
        .iter()
        .map(|(name, version, value)| ((*name).to_owned(), *version, value.to_vec()))
        .collect()
}

/// The state of every version `show` lists, oldest first.
#[track_caller]
fn states(shown: &Run) -> Vec<String> {
    shown.json()["versions"]
        .as_array()
        .expect("show lists versions")
        .iter()
        .map(|version| {
            version["state"]
                .as_str()
                .expect("a version has a state")
                .to_owned()
        })
        .collect()
}

// Read after write. One program makes the vault and stores each shape of
// secret: plain, env-named, expiring, and not UTF-8. The other program
// reads every one back, and both print the same bytes for every read.
#[test]
fn a_vault_one_program_wrote_reads_the_same_in_the_other() {
    const NAMES: [&str; 4] = ["kept/plain", "kept/named", "kept/stale", "kept/blob"];

    in_both_orders(|first, second| {
        let vault = Shared::init(first);

        vault.set(first, "kept/plain", VALUE_ONE, &[]);
        vault.set(
            first,
            "kept/named",
            VALUE_TWO,
            &["--env-name", "FAKE_INTEROP_NAMED"],
        );
        vault.set(
            first,
            "kept/stale",
            VALUE_THREE,
            &["--expires", "2020-01-02"],
        );
        vault.set(first, "kept/blob", NOT_TEXT, &[]);

        // Neither program stores an empty value, so no shared vault can
        // hold one. Both refuse it in the same words and write nothing.
        for program in [first, second] {
            let refused = vault
                .fail(program, "\n", &["set", "kept/empty"])
                .assert_stderr("value must not be empty");

            assert!(refused.stdout.is_empty(), "{}", refused.stdout);
        }

        vault.both_refuse(
            first,
            second,
            &["show", "kept/empty"],
            msg::SECRET_NOT_FOUND,
        );

        // get opens each value with the identity and prints it redacted.
        for name in NAMES {
            let got = vault.same(first, second, &["get", name]).json();

            assert_eq!(got["name"], name);
            assert_eq!(got["version"], 1);
            assert_eq!(got["value"], "[REDACTED]");
        }

        // One batch reveal per reader returns every value as stored.
        let read = vault.same(
            first,
            second,
            &[
                "reveal",
                "kept/plain",
                "kept/named",
                "kept/stale",
                "kept/blob",
            ],
        );

        assert_eq!(
            revealed(&read),
            stored(&[
                ("kept/plain", 1, VALUE_ONE.as_bytes()),
                ("kept/named", 1, VALUE_TWO.as_bytes()),
                ("kept/stale", 1, VALUE_THREE.as_bytes()),
                ("kept/blob", 1, NOT_TEXT),
            ])
        );

        let entries = read.json_array();

        assert_eq!(entries[1]["envName"], "FAKE_INTEROP_NAMED");
        assert_eq!(entries[2]["expiresAt"], "2020-01-02T00:00:00Z");
        assert_eq!(entries[2]["expired"], true);

        // The metadata verbs take no passphrase. Both layouts must match.
        let listed = vault.same(first, second, &["list", "--json"]);

        assert_eq!(listed.json_array().len(), NAMES.len());
        vault.same(first, second, &["list"]);

        let stale = vault.same(first, second, &["stale", "--json"]).json_array();

        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0]["name"], "kept/stale");
        vault.same(first, second, &["stale"]);

        for name in NAMES {
            vault.same(first, second, &["show", name, "--json"]);
            vault.same(first, second, &["show", name]);
        }
    });
}

// Alternating writers. The two programs add versions of one secret in
// turn, then take it through disable, delete, and purge between them.
// After every step both report the same state.
#[test]
fn both_programs_agree_on_a_secret_they_write_in_turn() {
    const NAME: &str = "turns/secret";

    in_both_orders(|first, second| {
        let vault = Shared::init(first);

        let one = vault
            .set(
                first,
                NAME,
                VALUE_ONE,
                &["--env-name", "FAKE_INTEROP_TURNS"],
            )
            .json();
        let two = vault.set(second, NAME, VALUE_TWO, &[]).json();
        let three = vault.set(first, NAME, VALUE_THREE, &[]).json();

        assert_eq!(one["version"], 1);
        assert_eq!(two["version"], 2);
        assert_eq!(three["version"], 3);

        // A later writer keeps the env name the first writer bound.
        assert_eq!(two["envName"], "FAKE_INTEROP_TURNS");
        assert_eq!(three["envName"], "FAKE_INTEROP_TURNS");

        // Both show one history and resolve the newest version.
        let shown = vault.same(first, second, &["show", NAME, "--json"]);

        assert_eq!(states(&shown), ["enabled", "enabled", "enabled"]);

        let newest = vault.same(first, second, &["reveal", NAME]).json();

        assert_eq!(newest["version"], 3);
        assert_eq!(newest["value"], VALUE_THREE);

        // One disables the newest, and both fall back to the same one.
        vault.ok(second, "", &["disable", NAME, "3"]);

        let shown = vault.same(first, second, &["show", NAME, "--json"]);

        assert_eq!(states(&shown), ["enabled", "enabled", "disabled"]);

        let fallback = vault.same(first, second, &["reveal", NAME]).json();

        assert_eq!(fallback["version"], 2);
        assert_eq!(fallback["value"], VALUE_TWO);

        // One deletes, and both refuse the read the same way.
        vault.ok(first, "", &["delete", NAME]);

        vault.both_refuse(first, second, &["get", NAME], msg::SECRET_DELETED);
        vault.both_refuse(first, second, &["reveal", NAME], msg::SECRET_DELETED);

        assert_eq!(
            vault.same(first, second, &["list", "--json"]).stdout,
            "[]\n"
        );

        let tombstone = vault.same(first, second, &["show", NAME, "--json"]).json();

        assert!(tombstone["deletedAt"].is_string());

        // The other purges, and both report every version destroyed.
        let purged = vault.ok(second, "", &["purge", NAME, "--yes"]).json();

        assert_eq!(purged["destroyedVersions"], 3);

        let shown = vault.same(first, second, &["show", NAME, "--json"]);

        assert_eq!(states(&shown), ["destroyed", "destroyed", "destroyed"]);

        vault.both_refuse(first, second, &["get", NAME], msg::SECRET_DELETED);

        assert_eq!(
            vault.same(first, second, &["list", "--json"]).stdout,
            "[]\n"
        );
        assert!(
            vault.fixture.version_rows().is_empty(),
            "a purge by {} must leave no envelope",
            second.name
        );
    });
}

// passwd by one program on the identity the other made. The key and the
// vault stay as they were. The new passphrase opens the identity for
// both, and both refuse the old one.
#[test]
fn a_passphrase_one_program_changed_holds_for_the_other() {
    const NAME: &str = "pass/secret";

    in_both_orders(|first, second| {
        let mut vault = Shared::init(first);

        vault.set(first, NAME, VALUE_ONE, &[]);

        let recipient = vault.fixture.recipient();
        let rows = dump(&vault);
        let next = vault.fixture.passphrase_file_with(NEXT_PASSPHRASE);

        let changed = vault.ok(second, "", &["passwd", "--new-passphrase-file", arg(&next)]);

        assert!(changed.stdout.is_empty(), "passwd reports on stderr only");

        // The file holds the same key under the new passphrase.
        assert_eq!(
            load_identity(&vault.fixture.identity, NEXT_PASSPHRASE)
                .to_public()
                .to_string(),
            recipient,
            "passwd by {} must keep the key",
            second.name
        );
        assert_eq!(mode_of(&vault.fixture.identity), 0o600);
        assert_no_leftover_identity(&vault);
        assert_unchanged(&vault, &rows, "passwd");

        // The fixture still hands over the old passphrase here.
        vault.both_refuse(
            first,
            second,
            &["reveal", NAME],
            msg::IDENTITY_DECRYPT_FAILED,
        );

        vault.fixture.passphrase_file = next;

        let read = vault.same(first, second, &["reveal", NAME]).json();

        assert_eq!(read["value"], VALUE_ONE);
    });
}

/// Asserts what must hold after a rekey, whichever program ran it.
/// `report` is what the rekey printed, and `previous` is the recipient
/// it retired. Returns the recipient the vault stores now.
#[track_caller]
fn assert_rekeyed(vault: &Shared, report: &Value, previous: &str) -> String {
    let recipient = vault.fixture.recipient();

    assert_ne!(recipient, previous, "a rekey must rotate the recipient");
    assert_eq!(report["recipient"], recipient.as_str());

    // Both programs keep X25519 keys, the key type of the shared vault
    // format. A post-quantum recipient starts with `age1pq1`, and both
    // refuse to seal a value to one.
    assert!(
        recipient.starts_with("age1") && !recipient.starts_with("age1pq1"),
        "the stored recipient must be an X25519 recipient: {recipient}"
    );
    recipient
        .parse::<key::Recipient>()
        .expect("the stored recipient must parse as an X25519 recipient");

    // The identity file opens with the passphrase and holds that key.
    let live = vault.fixture.key();

    assert_eq!(
        live.to_public().to_string(),
        recipient,
        "the identity file must hold the key the vault is sealed to"
    );
    assert_no_leftover_identity(vault);

    // Every envelope left opens under the live key, older versions too.
    for row in vault.fixture.version_rows() {
        let frame = vault.fixture.open_frame(&live, &row);

        assert_eq!(frame.address, envelope::address(&row.name, row.number));
    }

    recipient
}

// rekey by each program in turn on one vault. After each rekey the other
// program reads every secret, and a write between the two rekeys reads
// back too. The key stays an X25519 key throughout.
#[test]
fn a_vault_rekeyed_by_either_program_stays_readable_by_both() {
    in_both_orders(|first, second| {
        let vault = Shared::init(first);

        vault.set(first, "rot/plain", VALUE_ONE, &[]);
        vault.set(
            first,
            "rot/bound",
            VALUE_TWO,
            &["--env-name", "FAKE_INTEROP_ROT", "--expires", LATER],
        );
        vault.set(first, "rot/blob", NOT_TEXT, &[]);
        vault.set(first, "rot/turns", VALUE_ONE, &[]);
        vault.set(first, "rot/turns", VALUE_THREE, &[]);

        let mut wanted = stored(&[
            ("rot/blob", 1, NOT_TEXT),
            ("rot/bound", 1, VALUE_TWO.as_bytes()),
            ("rot/plain", 1, VALUE_ONE.as_bytes()),
            ("rot/turns", 2, VALUE_THREE.as_bytes()),
        ]);

        let made = vault.fixture.recipient();

        // The second program rotates the key of the first one's vault.
        let report = vault.ok(second, "", &["rekey"]).json();

        assert_eq!(report["rekeyedVersions"], 5);

        let rotated = assert_rekeyed(&vault, &report, &made);

        // The first program reads every secret under the new key.
        let read = vault.ok(first, "", &["reveal", "--prefix", "rot"]);

        assert_eq!(revealed(&read), wanted);

        // A write by the first program lands on the rotated key, and the
        // second program reads it with the rest.
        vault.set(first, "rot/later", VALUE_THREE, &[]);
        wanted.push(("rot/later".to_owned(), 1, VALUE_THREE.as_bytes().to_vec()));
        wanted.sort();

        let read = vault.ok(second, "", &["reveal", "--prefix", "rot"]);

        assert_eq!(revealed(&read), wanted);

        // The first program rotates the key again.
        let report = vault.ok(first, "", &["rekey"]).json();

        assert_eq!(report["rekeyedVersions"], 6);
        assert_rekeyed(&vault, &report, &rotated);

        let read = vault.ok(second, "", &["reveal", "--prefix", "rot"]);

        assert_eq!(revealed(&read), wanted);
    });
}

// migrate by one program on a format 1 vault. The harness rewrites the
// vault to the old format, as `Fixture::downgrade_to_v1` describes. The
// migration restores every row, and both programs then call it current.
#[test]
fn a_format_one_vault_migrated_by_one_program_is_current_for_both() {
    in_both_orders(|first, second| {
        let vault = Shared::init(first);

        vault.set(first, "old/plain", VALUE_ONE, &[]);
        vault.set(
            first,
            "old/bound",
            VALUE_TWO,
            &["--env-name", "FAKE_INTEROP_OLD", "--expires", LATER],
        );
        vault.set(first, "old/blob", NOT_TEXT, &[]);
        vault.set(first, "old/turns", VALUE_ONE, &[]);
        vault.set(first, "old/turns", VALUE_THREE, &[]);
        vault.ok(first, "", &["disable", "old/turns", "1"]);

        let current = blanked(dump(&vault));

        vault.fixture.downgrade_to_v1();

        // Both refuse a format 1 vault until one of them migrates it.
        vault.both_refuse(first, second, &["get", "old/plain"], msg::FORMAT_VERSION);

        let migrated = vault.ok(second, "", &["migrate"]).json();

        assert_eq!(migrated["migratedVersions"], 5);
        assert_eq!(migrated["result"], "migrated");

        // The migration puts back every row, envelopes aside. The format
        // version and the recipient are rows of that dump.
        assert_same_rows(
            &current,
            &blanked(dump(&vault)),
            &format!("{} ran migrate, envelopes aside", second.name),
        );

        // The first program reads every secret, and the second agrees.
        let read = vault.same(first, second, &["reveal", "--prefix", "old"]);

        assert_eq!(
            revealed(&read),
            stored(&[
                ("old/blob", 1, NOT_TEXT),
                ("old/bound", 1, VALUE_TWO.as_bytes()),
                ("old/plain", 1, VALUE_ONE.as_bytes()),
                ("old/turns", 2, VALUE_THREE.as_bytes()),
            ])
        );

        // Both report the vault as current. Each opens every envelope
        // to say so, the disabled version included, and changes nothing.
        let rows = dump(&vault);

        for program in [first, second] {
            let again = vault
                .ok(program, "", &["migrate"])
                .assert_stderr(msg::ALREADY_CURRENT);

            assert!(
                again.stdout.is_empty(),
                "{} found something left to migrate: {}",
                program.name,
                again.stdout
            );
            assert_unchanged(
                &vault,
                &rows,
                &format!("{} ran migrate again", program.name),
            );
        }
    });
}

// exec by one program on the vault the other wrote. The child gets each
// env-named secret with the stored value, whatever bytes it holds.
#[test]
fn exec_by_one_program_injects_the_secrets_the_other_stored() {
    /// A value a shell would act on, if anything passed it to one.
    const HOSTILE: &str = "fake $(echo no) `id` 'quoted' value-not-real";

    /// Writes each variable to its own file under the directory in `$0`.
    /// A file keeps the bytes of a value that is not text.
    const CHILD: &str = r#"printf '%s' "$FAKE_INTEROP_ONE" > "$0/one" &&
printf '%s' "$FAKE_INTEROP_TWO" > "$0/two" &&
printf '%s' "$FAKE_INTEROP_BLOB" > "$0/blob""#;

    in_both_orders(|first, second| {
        let vault = Shared::init(first);

        vault.set(
            first,
            "run/one",
            VALUE_ONE,
            &["--env-name", "FAKE_INTEROP_ONE"],
        );
        vault.set(
            first,
            "run/two",
            HOSTILE,
            &["--env-name", "FAKE_INTEROP_TWO"],
        );
        vault.set(
            first,
            "run/blob",
            NOT_TEXT,
            &["--env-name", "FAKE_INTEROP_BLOB"],
        );

        let out = vault.fixture.root().join("child");

        mkdir(&out, 0o700);

        vault.ok(second, "", &["exec", "--", "sh", "-c", CHILD, arg(&out)]);

        for (file, value) in [
            ("one", VALUE_ONE.as_bytes()),
            ("two", HOSTILE.as_bytes()),
            ("blob", NOT_TEXT),
        ] {
            assert_eq!(
                fs::read(out.join(file)).expect("the child wrote the variable"),
                value,
                "the child of {} must see what {} stored in {file}",
                second.name,
                first.name
            );
        }
    });
}

/// Text of exactly `len` bytes that says it is fake.
fn filler(len: usize) -> Vec<u8> {
    b"fake-filler-not-real "
        .iter()
        .copied()
        .cycle()
        .take(len)
        .collect()
}

/// The size of the encrypted chunks in an envelope: what is left after
/// the age header and the payload nonce. The header is text and ends
/// with the one line that starts with `---`.
#[track_caller]
fn chunk_bytes(envelope: &[u8]) -> usize {
    const MAC_LINE: &[u8] = b"\n--- ";

    let mac = envelope
        .windows(MAC_LINE.len())
        .position(|window| window == MAC_LINE)
        .expect("an age header ends with a MAC line");

    let line_end = envelope[mac + 1..]
        .iter()
        .position(|byte| *byte == b'\n')
        .expect("the MAC line ends with a newline");

    envelope.len() - (mac + 1 + line_end + 1) - NONCE
}

// Values across the chunk boundary of age. age encrypts 64 KiB of
// plaintext per chunk, and a full last chunk takes no empty one after
// it. Both age libraries changed code at that edge. So one program
// seals plaintexts that end just under, on, and just over the boundary,
// and the other reads them.
#[test]
fn values_at_the_chunk_boundary_of_age_read_the_same_in_the_other_program() {
    // The name, the size of the framed plaintext, and the chunks it
    // fills.
    const EDGES: [(&str, usize, usize); 3] = [
        ("edge/under", CHUNK - 1, 1),
        ("edge/exact", CHUNK, 1),
        ("edge/over", CHUNK + 1, 2),
    ];

    in_both_orders(|first, second| {
        let vault = Shared::init(first);
        let mut wanted = Vec::new();

        for (name, framed, chunks) in EDGES {
            // The frame header sits ahead of the value in the plaintext.
            let header = Frame {
                address: envelope::address(name, 1),
                env_name: None,
                expires_at: None,
                value: Vec::new(),
            }
            .encode()
            .len();

            let value = filler(framed - header);

            vault.set(first, name, &value, &[]);

            // The stored length says how much plaintext was sealed and
            // in how many chunks. Each chunk adds one tag. So this fails
            // if a value missed the boundary it was sized for.
            let sealed = chunk_bytes(&vault.fixture.newest_enabled(name).envelope);
            let filled = sealed.div_ceil(CHUNK + TAG);

            assert_eq!(
                (sealed - filled * TAG, filled),
                (framed, chunks),
                "{name} as {} sealed it",
                first.name
            );

            wanted.push((name.to_owned(), 1, value));
        }

        // One batch reveal per reader, to pay the passphrase KDF once.
        let read = vault.same(
            first,
            second,
            &["reveal", "edge/under", "edge/exact", "edge/over"],
        );

        assert!(
            revealed(&read) == wanted,
            "{} must read back the values {} sealed at the chunk boundary",
            second.name,
            first.name
        );
    });
}

// Reads change nothing. The vault holds rows in every state, written by
// both programs. After each read-only verb by either program, every row
// of every table is what it was, and so is the identity file.
#[test]
fn a_read_by_either_program_changes_no_row() {
    const READS: [&[&str]; 10] = [
        &["get", "read/plain"],
        &["reveal", "--prefix", "read"],
        &["list"],
        &["list", "--json"],
        &["list", "read"],
        &["show", "read/turns"],
        &["show", "read/gone", "--json"],
        &["show", "read/purged"],
        &["stale"],
        &["stale", "--json"],
    ];

    in_both_orders(|first, second| {
        let vault = Shared::init(first);

        vault.set(first, "read/plain", VALUE_ONE, &[]);
        vault.set(
            second,
            "read/bound",
            VALUE_TWO,
            &["--env-name", "FAKE_INTEROP_READ", "--expires", LATER],
        );
        vault.set(
            first,
            "read/stale",
            VALUE_THREE,
            &["--expires", "2020-01-02"],
        );
        vault.set(second, "read/blob", NOT_TEXT, &[]);

        // A disabled version, a deleted secret, and a purged one.
        vault.set(first, "read/turns", VALUE_ONE, &[]);
        vault.set(second, "read/turns", VALUE_TWO, &[]);
        vault.ok(first, "", &["disable", "read/turns", "1"]);
        vault.set(second, "read/gone", VALUE_THREE, &[]);
        vault.ok(first, "", &["delete", "read/gone"]);
        vault.set(first, "read/purged", VALUE_ONE, &[]);
        vault.ok(second, "", &["purge", "read/purged", "--yes"]);

        let rows = dump(&vault);
        let identity = fs::read(&vault.fixture.identity).expect("read the identity");

        for args in READS {
            let mut printed = Vec::new();

            for program in [first, second] {
                let event = format!("{} ran {}", program.name, args.join(" "));

                printed.push(vault.ok(program, "", args).stdout);

                assert_unchanged(&vault, &rows, &event);
                assert!(
                    fs::read(&vault.fixture.identity).expect("read the identity") == identity,
                    "the identity file changed after {event}"
                );
            }

            // Rows in every state print the same from both programs.
            assert_same_output(first, &printed[0], second, &printed[1], args);
        }
    });
}
