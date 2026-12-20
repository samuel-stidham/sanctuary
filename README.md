# ![sanctuary](docs/assets/sanctuary-lockup.svg)

sanctuary is the Rust version of
[SafetyBox](https://github.com/samuel-stidham/safetybox), a single-user,
CLI-first secrets manager for *nix. It keeps named, versioned secrets in
a SQLite vault. Every value is sealed in an
[age](https://age-encryption.org) envelope before it touches disk.

## Documentation

The documentation for both versions lives in one place.

- Read it at <https://samuel-stidham.github.io/safetybox-docs/>.
- Its source is
  [samuel-stidham/safetybox-docs](https://github.com/samuel-stidham/safetybox-docs).

It covers install, a getting started guide, a full tutorial, the
command reference, configuration, and the security model. Every
example there works with `sanctuary`.

## Install

```sh
cargo install sanctuary
```

## Two versions, both maintained

SafetyBox exists in two versions, and both are maintained.

| Version | Command | Repository |
| --- | --- | --- |
| Go | `safetybox` | [samuel-stidham/safetybox](https://github.com/samuel-stidham/safetybox) |
| Rust | `sanctuary` | this repository |

The Go version came first and is the reference. sanctuary is a rewrite
of it in idiomatic Rust, held to the same features and the same
behavior. Neither version replaces the other.

The two commands have different names, so both can sit on one PATH.
They read the same vault and the same identity file, at the same paths.
A vault created by one opens with the other.

Each version carries its own version number. sanctuary names the Go
release it is compatible with in its version line.

```console
$ sanctuary --version
sanctuary 0.1.3 (Rust, compatible with safetybox v4.1.0)
```

A behavior change lands in both versions. The Go release is tagged
first, then sanctuary moves its reference to that tag.

## Status

Every command of the Go version is ported: `init`, `set`, `get`,
`reveal`, `exec`, `passwd`, `rekey`, `migrate`, `show`, `list`,
`stale`, `disable`, `delete`, and `purge`. Each one reads and writes
the vault and the identity the Go version uses, and prints what the Go
version prints. sanctuary passes all 254 tests of the shared suite, as
the Go version does. Eight of those tests drive both versions against
one vault, and check nothing under plain `cargo test`.

sanctuary has only been run against test vaults so far. Back up the
vault file and the identity file before the first run against real
secrets. [PORTING.md](PORTING.md) records each step and what was
checked.

## How parity is held

One conformance suite runs against both binaries. It drives each binary
as a black box, so it tests behavior and never the code behind it.

The Go binary must pass every test before a result from the Rust binary
counts. A test is never edited to make the port pass. The suite
currently holds 254 tests, and [tests/PARITY.md](tests/PARITY.md) maps
each Go test to its counterpart here.

Eight of those tests drive both binaries against one vault and one
identity. Each runs in both orders: the Go version first and sanctuary
second, then the reverse. Each program must read what the other wrote,
and change it without harm to the other. These tests need the Go
binary, so `make test-oracle` runs them. Under plain `cargo test`
there is no Go binary to pair with. Each of the eight returns at once
and checks nothing, and cargo still counts it as passed.

The reference is built from a pinned commit of the Go repository.
`src/reference.rs` records that commit and its tag, and nothing else
does. The version line and the `Makefile` both read it.

## Intended differences

sanctuary differs from the Go version in presentation only.

| What | Go version | Rust version |
| --- | --- | --- |
| Command name, in help and in hints | `safetybox` | `sanctuary` |
| Version line | `safetybox version v4.1.0` | `sanctuary 0.1.3 (Rust, compatible with safetybox v4.1.0)` |
| Banner and name on the root help page | `SAFETYBOX`, then `Safetybox` | `SANCTUARY`, then `Sanctuary` |
| Help layout | cobra | laid out by sanctuary, in clap's vocabulary |
| Wording of an unknown flag or an unknown command | cobra | clap, cut to one line |
| Completion scripts | cobra | `clap_complete` |

Everything else is the same: the vault and identity formats, the
environment variables, result output, log records, prompts, and exit
codes. A miscounted command line reads the same in both, such as
`too few arguments: set accepts 1 argument`.

The documentation lists
[every difference](https://samuel-stidham.github.io/safetybox-docs/two-versions.html),
down to the detail text of a few errors.

## Configuration

sanctuary uses the Go version's paths and variables, unchanged. The
vault lives at `$XDG_DATA_HOME/safetybox/vault.db`. The identity lives
at `$XDG_CONFIG_HOME/safetybox/identity.age`. The directory keeps the
name `safetybox` so both commands open one vault.

A flag beats an environment variable, and both beat the default. The
flags are `--vault` and `--identity`. The environment variables are
`SAFETYBOX_VAULT` and `SAFETYBOX_IDENTITY`.

## Development

`make help` lists every target. Building the reference needs a Go
toolchain and a local clone of the Go repository. `ORACLE_REPO` in the
`Makefile` points at that clone.

```sh
make oracle        # build the Go reference into target/oracle/
make test-oracle   # run the conformance suite against the Go reference
make test          # run the unit tests and the suite against sanctuary
make parity        # check every Go test is ported or accounted for
make lint          # rustfmt and clippy
```

The suite never touches a real vault. Each test runs in its own
temporary home directory, with the `SAFETYBOX_*` and `XDG_*` variables
removed.

## Security

sanctuary seals every value to an X25519 key, and X25519 keys are not
post-quantum. `age` 0.13.0 deprecates X25519 key generation and its
X25519 recipient type for that reason. sanctuary uses both, and prints
no warning about this.

Whoever keeps a copy of the vault file could decrypt its sealed values
later, once a quantum computer can break X25519. A backup of the vault
file is such a copy. sanctuary has no server and no network code of
its own. The passphrase guards the identity file, and adds nothing to
the encryption of the values. The identity file is a different case:
it is sealed with a passphrase through scrypt, and `age` labels that
encryption post-quantum.

The key type stays because it is part of the on-disk format the two
versions share. A post-quantum key would change the recipient stored
in the vault, every envelope, and the key in the identity file.
sanctuary has no post-quantum key option, and `rekey` generates
another X25519 key. The Go version's
[changelog](https://github.com/samuel-stidham/safetybox/blob/main/CHANGELOG.md)
carries a fuller note, under 4.1.0.

## License

MIT. See `LICENSE`.
