# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.11.0] - 2026-12-13

### Changed

- **Breaking: no `chrono` type in the public API** (`affinidi-keri-core`;
  chrono is unmaintained, RUSTSEC-2026-0543; affinidi-tdk-rs#1176).
  `EscrowedEvent::escrowed_at` and `PartiallyWitnessedEntry::escrowed_at` are
  `std::time::SystemTime` (were `chrono::DateTime<Utc>`), and
  `Escrow::prune` takes a `std::time::Duration` (was `chrono::Duration`). A
  `max_age` reaching back before the Unix epoch keeps every entry. Escrow
  times are in-memory only, so nothing on the wire or on disk changes.
- The clock is read through `affinidi_time::now()`, which also works on
  `wasm32-unknown-unknown`. `chrono` is no longer a dependency, and its
  advisory ignore is gone from `deny.toml` and the CI audit.

## [0.10.0] - 2026-12-08

Follow-ups from the SEC-4254 verification (items 6 and 7, and the lower
keri-rs items).

### Security

- **Every seal shape that anchors a registry event counts for the
  anti-omission check** (KERI-B001, `affinidi-keri-core`). A 2.x registry
  event was anchored by any seal whose `d` was its SAID, but only `{s, d}`
  (in that key order), `{i, s, d}` and digest-only seals were attributed, so
  a withheld revocation anchored by `{d, s}`, a typed `{t, d}`, or a bare
  SAID after earlier `{s, d}` seals read as issued. Seal keys are now matched
  as a set; a seal naming a subject (`i`) is attributed when the subject is a
  registry or credential of the stream, and anchors a 2.x event only when it
  is that event's registry; any other seal is attributed from the first KEL
  event that anchors one of the stream's 2.x registry events.
- **CESR parsing is linear in the stream** (VLM-4617 / FTL-32282,
  `affinidi-keri-core`). Each attachment group, and each item of a
  count-mode group, re-checked the rest of the stream for non-ASCII bytes,
  so cost grew with the square of the input before any signature check.
  Attachments are now read from ASCII runs found once per `parse_all`
  buffer and passed down as `&str`. A non-ASCII body (CBOR, MessagePack,
  UTF-8 JSON) after a message's attachments no longer fails the stream.
- **A fork signed only by retired keys no longer brands an identifier
  duplicitous** (keri-rs #39 / KERI-B006, `affinidi-keri`,
  `affinidi-keri-db`). The `Judge` records it (new
  `JudgeResult::RetiredKeyFork`, `DuplicityEvidence::retired_keys`,
  `DuplicityRecord::retired_keys`) and keeps accepting the identifier's
  events, including after a recovery rotation. A fork signed by the current
  keys is still `DuplicityDetected` and flags the prefix. A conflicting
  event is verified against the current key state when it falls after the
  last establishment event (new `Kever::at`), and otherwise against key
  states rebuilt once per establishment event, instead of a full KEL replay
  per request. Prefixes a 0.9.0 Judge already flagged for a retired-key fork
  stay flagged.
- **A store-backed identifier resumes at the head of its log** (KERI-B005,
  `affinidi-keri`). `Hab` writes its resumable state with every event, not
  only inception, and `Habery::resume` checks the resumed identifier against
  the store's re-verified KEL (new `Hab::verify_current`): a rolled-back or
  stale record is refused rather than signing with retired keys or forking
  the log. `Hab::resume` alone reads no log and still checks only that the
  state is well formed.

## [0.9.0] - 2026-12-06

Security hardening from the SEC-4254 review: the CESR parser, direct mode and
the `Judge` fail closed, and the `Judge` keeps its duplicity verdicts across
restarts. Unused public API is removed.

### Security

- **The CESR parser bounds attachment-group nesting** (`affinidi-keri-core`).
  Nested attached-material wrappers (1.x `-V`, 2.x `-C`) deeper than
  `parser::MAX_ATTACHMENT_NESTING` (8) fail with the new
  `CoreError::NestingTooDeep`. A few kilobytes of nested wrappers used to
  overflow the stack and abort the process before any signature was checked.
- **Direct mode and the `Judge` fail closed** (`affinidi-keri`). A `rot`,
  `ixn` or `drt` for a prefix with no key state is an error
  (`KeriError::NotFound`), never `Ok` / `Accepted` without verification. Key
  state is rebuilt from the store's KEL, every event re-verified, the first
  time a prefix is touched (new `direct::load_kever`), so a restarted
  verifier verifies as before, and a replayed inception cannot overwrite a
  stored KEL. The `Judge` checks an event's SAID before its first-seen
  decision.
- **Direct mode refuses message types it does not verify** (`affinidi-keri`):
  any ilk other than `icp`, `dip`, `rot`, `ixn`, `drt` and `rct` fails with
  `CoreError::UnexpectedIlk` instead of being stored unverified under its
  claimed SAID.
- **Receipts are verified before they are stored** (`affinidi-keri`): every
  couple of an `rct` must be a valid non-transferable signature over the
  receipted event as the store's KEL holds it at `i`/`s`. Receipts are now
  stored under the receipted event's SAID (previously the `rct`'s own `d`).
- **Digest-only anchors count for the anti-omission check**
  (`affinidi-keri-core`). Once an issuer anchors a registry event of the
  stream by bare SAID or `{d}` seal, a later digest-only seal whose event is
  not in the stream fails the read with `MissingAnchoredEvent`; a withheld
  revocation anchored that way used to read as issued.
- **A message's size comes from its own `v` field** (`affinidi-keri-core`):
  a version-shaped token before `v` no longer decides where a message ends.
- **`Hab`** (`affinidi-keri`): a failed rotation keeps the pre-rotated keys;
  a rotation that would leave fewer backers than the backer threshold is
  refused before it is signed; `Hab::resume` refuses key generations the
  type cannot reach.

- **The `Judge` keeps its verdicts across restarts** (KERI-03,
  `affinidi-keri`, `affinidi-keri-db`). Duplicity flags and the Duplicitous
  Event Log are persisted through the store and loaded by `Judge::new`; a
  restarted Judge still refuses a duplicitous prefix and still holds the
  evidence.
- **The `Judge` verifies a conflicting event against the key state at its
  own sequence number** (KERI-B006), replayed from the stored KEL, not the
  current one, so a fork signed by a key a later rotation retired is
  recorded as duplicity. A rotation that validly supersedes interaction
  events (KERI recovery) is accepted rather than refused, and a replay of an
  event a recovery superseded is `DuplicateAccepted`.
- **A recovery no longer bricks a stored prefix** (`affinidi-keri`,
  `affinidi-keri-db`). `KeriStore::store_event` makes the event the KEL's
  tip, dropping the KEL and first-seen entries above it (the interaction
  events a superseding rotation replaced). `direct::load_kever` rebuilds a
  store written before this, which still holds them: an entry that chains to
  an event the KEL replaced, and everything after it, is not part of the log.
  An entry that chains to nothing known still fails the rebuild.
- **`IssuerLog::replay` enforces the witness threshold** (KERI-D03,
  `affinidi-keri-core`): an event whose key state has `bt > 0` needs valid
  signatures from `bt` of its backers (attached witness signatures, receipt
  couples, or an `rct` in the stream).
- **CBOR and MessagePack bodies nest at most 128 levels** (KERI-D01), as JSON
  and native bodies do; rmp-serde allowed 1024 and ciborium 256.
- **A non-transferable basic prefix with next keys is refused** (KERI-D04),
  as keripy refuses it.
- **Declared sizes and threshold weights use checked arithmetic** in the
  native body reader (KERI-D05): an overflow is an error, not a panic or a
  wrap.
- **A malformed signature verifies as invalid** (KERI-D07,
  `affinidi-keri-crypto`): `Verfer::verify` returns `Ok(false)` for a
  signature of the wrong length or an unparseable ECDSA signature, so one bad
  signature no longer aborts a threshold the others meet.

### Changed (breaking)

- `KeriStore` has three new required methods, `put_duplicity`,
  `list_duplicitous` and `get_duplicity_records` (with the new
  `affinidi_keri_db::DuplicityRecord`), and `store_event` /
  `store_event_with_hab` remove the prefix's KEL and first-seen entries above
  the stored event. `LmdbStore` creates its two new tables (`dups`, `dels`)
  in an existing store on open; no migration is needed.
- `Judge::new` returns `Result<Judge, KeriError>`: it fails if the persisted
  duplicity state cannot be read. `DuplicityEvidence` derives `PartialEq`
  and `Eq`.
- `IssuerLog::replay` fails for a witnessed KEL whose events do not carry
  their witness threshold of receipts.
- `Kever::new` refuses a non-transferable basic prefix that commits to next
  keys; CBOR and MessagePack bodies nested deeper than 128 fail to parse.
- `CoreError` has a new variant, `NestingTooDeep { max }`.
- `direct::process_parsed` / `process_message` and `Judge::process` return
  errors where they used to return success: an update with no key state, an
  unknown ilk, and an unverifiable or empty receipt.

### Removed (breaking)

Public items nothing calls, here or in any known consumer.

- **The lenient parser** (`affinidi-keri-core`): `parser::parse_next_lenient`,
  `parser::parse_all_lenient`, the `Attachment::Unknown` variant they alone
  produced, and `ParsedMessage::has_uninterpreted_attachments`, which could only
  report on that variant. Parsing is strict only: an attachment group the
  parser cannot interpret fails the stream, as `parse_next` and `parse_all`
  already did.
- `said::DEFAULT_DIGEST_CODE` (`affinidi-keri-core`), a constant nothing read.
- `keys::sn_dg_key` (`affinidi-keri-db`), a key encoder no table uses.
- `direct::KeyStateEntry` (`affinidi-keri`), a snapshot type nothing built.
- `parser::parse_next_in` (`affinidi-keri-core`), which parsed one message
  with a caller-held genus. `parse_next` reads one message as a stream of its
  own; `parse_all` keeps the genus across the messages of a stream.
- `ParsedMessage::witness_sigs` (`affinidi-keri-core`). The signatures remain
  in `attachments` as `Attachment::WitnessSigs`.
- `Version::with_genus` (`affinidi-keri-core`). Set the public `genus` field
  instead.
- `Inception::with_config_traits` (`affinidi-keri`). Set the public
  `config_traits` field instead.

## [0.8.1] - 2026-11-11

### Added

- **`affinidi-keri`'s LMDB store is an optional feature, `store`**, on by
  default. Without it the crate is the controller (`controller`) and the
  store-free `Hab` (`*_event`, `resume`), and depends on no database: a
  `did:webs` controller keeps its key event log in `keri.cesr`, so it no
  longer compiles LMDB (`heed`). `store` gates `affinidi-keri-db`, `Habery`,
  direct mode, the `Judge`, `KeriError::Db` and the `Hab` operations that
  write to a store. CI builds, lints and tests the crate without it, and fails
  if a database reaches its tree. Nothing changes for a default build.

## [0.8.0] - 2026-11-11

Native CESR bodies (P8), keripy's delegated rotation, and the `EO` and `DND`
configuration traits. Checked against keripy 2.1.0-dev1 (b70986f) with new
keripy fixtures.

### Changed (breaking)

- **A delegated rotation names no delegator**, as keripy's `drt`: it carries
  a rotation's fields and no `di` (in 1.x, no `c` either), and the delegator is
  the one the `dip` named. `DelegatedRotationEvent::delegator` is removed and
  `c` is optional on read. `Kever::verify_update_delegated` checks keripy's
  field list, refusing `di`, and verifies the anchor against the delegator
  recorded at inception. keripy's delegated rotations were refused before.
- **`EO` and `DND` are enforced** (KERI spec, Configuration traits field): an
  establishment-only identifier's interaction events are refused, and so is a
  delegated event whose delegator has `DND`, though anchored. `EO`, `DND` and
  `DID` are inception-only: a version 2 rotation's `c` no longer adds them
  (keripy ignores them there).
- **`DelegatorAnchors` has a new required method, `delegator_traits`**: the
  delegator's verified configuration traits. It has no default, so an
  implementation cannot fail open.

### Added

- **Native CESR message bodies are read (P8)**, keripy's default kind: every
  KERI message type and the ACDC registry, section and field-map messages,
  decoded to the SAD keripy reads, accepted only in keripy's canonical
  encoding, with SAIDs verified over the native body. Field-map and list
  nesting is bounded at 128. An expanded aggregate section (`A`) is refused as
  unsupported. Native bodies are not written.
- The kind is taken from the message throughout (`Kever::new_from_parts`,
  `verify_update_owned`, the registry reader), not assumed to be JSON.
- Keripy fixtures `v2-native-recovery`, `v2-native-delegated`,
  `v2-native-messages`, `v2-issued-native`, `v2-revoked-native`,
  `v2-eo-interaction`, `v2-eo-rotation`, `v2-eo-in-rotation`,
  `v2-dnd-delegator`.

### Fixed

- `DelegationProof::from_seal_source_couple` reads any CESR number, so a 2.x
  delegated event's `MAAB` anchor parses.
- Threshold weights are bounded to 0..1, as keripy bounds them.

## [0.7.0] - 2026-11-10

Rotations as keripy verifies them, and superseding recovery. Checked against
keripy 2.1.0-dev1 (b70986f) with new keripy fixtures. Requires affinidi-cesr
0.1.4.

### Changed (breaking)

- **A rotation's prior next threshold is met by the committed positions its
  signatures expose** (keripy `Kever.exposeds`): a signature exposes the
  digest at its ondex when the key at its index digests to it; a current-only
  signature exposes none. A rotation may reorder its keys, reveal only some
  (the rest stay in reserve), or add keys never committed to. Before, it had
  to list every committed key, in order, and keripy's reordered rotations were
  refused. `KeyState::apply_rotation` no longer checks the commitment; `Kever`
  does, from the signatures.
- **`Signer::sign_indexed(message, index, only)` takes keripy's meaning of
  `only`**: `true` signs current-only (`B`, `D`, `F`), `false` both lists at
  the same position (`A`, `C`, `E`), keripy's default. It was the other way
  round. Pass `false` to keep writing what was written before.

### Added

- **Superseding recovery (P7)**: a non-delegated rotation after the last
  establishment event may supersede the interaction events there (keripy's
  rules A0–A2). A rotation never supersedes a rotation; a superseding `drt`
  (rule B) is refused as unsupported. `Kever::update` is `verify_update` then
  `apply_verified_update`.
- `IssuerLog::with_superseded`: a registry event anchored only in superseded
  events reads as not having happened, so a recovery undoes, say, a
  revocation a compromised key anchored. `IssuerLog::replay` records them.
- Keripy fixtures `v2-reordered-rotation`, `v2-superseding-recovery`,
  `v2-rotation-cannot-supersede-rotation`, `v2-stale-recovery`.

### Fixed

- **Big indexed signatures (`2A…`) parse**, with the indexer's own code
  lengths (via affinidi-cesr 0.1.4, which also reads `A` as both lists and
  `B` as current only).

## [0.6.2] - 2026-11-10

What did:webs needs to write KERI 2.0 (affinidi-did-webs 0.11). Checked against
keripy 2.1.0-dev1 (b70986f).

### Added

- **`composer::compose_endorsed`**: a message signed by a transferable AID, one
  transferable indexed signature group (`-F` in 1.x, `-X` in 2.x) naming the
  establishment event. In 2.x the sequence number is a `Number` in its smallest
  code (`MAAB`), as keripy's `messagize` writes it. Reproduces keripy's bytes
  (new keripy fixture `v2-endorsed-replies`).
- **`RegistryState::resume`**: the state to continue a 2.x registry from,
  read from the published stream and checked as the reader checks it. A writer
  needs no registry store of its own.
- **`designation_with_rules`** (and `RegistryState::designation_with_rules`):
  a designation with the rules section `r` its schema requires; the SAID covers
  both sections compact. New fixture `v2-designation-with-rules`, which keripy
  verifies.
- **`parser::number_value`**: a sequence number as an attachment carries it, a
  1.x `Seqner` or a 2.x `Number`.

### Fixed

- **A 1.x credential's signature group must name its establishment event's own
  sequence number.** keripy looks the event up by the number and then compares
  the SAID, so a group with the right SAID at the wrong number verified here
  and nowhere else.

## [0.6.1] - 2026-11-10

Credential registries, in both versions, read and written. Checked against
keripy 2.1.0-dev1 (b70986f) both ways: keripy-built registries verify here, and
registries written here verify in keripy (`vet` / `vetBinds`).

### Added

- **Reading registries** (`affinidi_keri_core::registry`): which credentials of
  a schema, issued by an AID, stand as of a point in its KEL. Covers v1
  (`vcp`/`iss`/`rev`, `ri`) and v2 (`rip` + `bup`, `rd`, with the blinded state
  disclosed as `-a` groups).
  - `IssuerLog::replay` / `IssuerLog::new`, `.as_of(versionId)` (judged by
    anchor position in the KEL), `registry::designations`.
  - **Fails resolution, rather than skipping:** a registry event the KEL anchors
    but the stream leaves out (keripy reads such a credential as issued); an
    unanchored event; an undisclosed update; duplicity; a broken chain; an
    unknown state. `upd` is not accepted, matching keripy.
- **Writing registries** (`registry::write`):
  - `RegistryState::incept` (`rip`);
  - `designation` (the `acm` credential, its SAID over the compact form, as
    keripy computes it);
  - `update` (`bup` with its `-a` disclosure, a fresh UUID per update);
  - `RegistryEvent::seal` for the anchoring `ixn`, which the caller signs;
  - `compose`.
- Reading the `-a` BlindedStateQuadruples group, and ACDC message field sets per
  version from keripy.
- **Conformance fixtures:**
  - `affinidi-keri-core/tests/fixtures/keripy-v2-registries/`, built by keripy;
  - `affinidi-keri/tests/fixtures/ours-v2-registries/`, written by us, with
    `verify_ours_registries.py` to check them in keripy.


## [0.6.0] - 2026-11-10

KERI version 2. The library reads and writes KERI v2 event logs, and both
directions are checked against keripy 2.1.0-dev1 (b70986f): fixtures keripy
generated must verify here with keripy's exact key state, and logs our
controller writes must verify in keripy. Native CESR message bodies, v2 ACDC
registries and delegated rotation (`drt`) are not in this release.

### Added

- **Reading KERI v2** (`affinidi-keri-core`):
  - 19-character v2 version strings;
  - genus-version counters, with a stream treated as v1 until one switches it;
  - keripy's v2 attachment counter table (`-C -K -L -M -O -S -X`, quadlet
    counts, big forms);
  - message field sets per version and message type, copied from keripy's
    `serdering.py` and pinned by a test;
  - v1 → v2 migrated logs, with attachments read in the stream's genus.
- **Writing KERI v2**: the controller writes v2 by default, in the log's own
  version (`Inception::with_version`, `ControllerState::upgrade`,
  `ProtocolVersion`). `Hab` writes either version, v1 by default
  (`InceptionConfig::version`, `Hab::upgrade`).
- **Conformance fixtures, in both directions**:
  - `affinidi-keri-core/tests/fixtures/keripy-v2/`: generated by keripy;
  - `affinidi-keri/tests/fixtures/ours-v2/`: written by our controller, with
    `verify_ours.py` to check them in keripy.

### Changed

- **A log never goes down a version.** keripy accepts a v1 event after a v2
  one; this library refuses it.
- **Anything a reader can't parse fails**, rather than being skipped. Native
  CESR bodies are refused by name.
- **The kever enforces keripy's field sets** on `icp`, `dip`, `rot` and `ixn`.
- **The v2 counter codes changed**: the previous v2 mapping matched no other
  implementation.
- `Version` gains `genus`, and `SerializationKind` gains `Cesr`. Both are now
  `#[non_exhaustive]`.
- `CoreError::Unsupported` is new.
- `InceptionConfig` gains `version`.
- `incept()` now writes v2 unless told otherwise.

### Fixed

- **v1 rotations from 0.5.x carried a `c` field keripy refuses**: both `Hab`
  and the controller wrote it, so keripy would reject every rotation either
  produced. They no longer write it, and the kever refuses it.
- **Simple thresholds (`kt`, `nt`) and the witness threshold (`bt`) are hex**,
  as keripy reads and writes them. Thresholds of 10 or more were decimal.
- **A single-clause weighted threshold written flat** (`["1/2","1"]`, keripy's
  form) is now read.

## [0.5.1] - 2026-11-09

### Added

- **`affinidi_keri::controller`: identifiers whose keys this library never
  holds.** `Hab` derives every key from one salt, which suits a wallet but not
  a custodian whose keys live in an HSM, an enclave or a key service, or one
  that shares control with someone else. The new module builds events from
  public material alone and takes signatures as they arrive:
  - `incept`, `ControllerState::rotate` and `ControllerState::interact` return
    a `PendingEvent` — serializable, so it can wait for a remote signer.
  - Next keys are `NextKey::Digest` or `NextKey::PublicKey`, so a second
    party's recovery key can be committed from its digest alone.
  - `PendingEvent::sign_with` takes a `KeySigner` (implemented for `Signer`);
    `add_signature` takes a raw signature made elsewhere. Each is verified
    when added.
  - `PendingEvent::finish` refuses unless the signatures meet the event's
    `kt` and, for a rotation, the prior event's `nt`, then returns the signed
    event and the `ControllerState` it produces.

  With `n = [H(R′), H(K)]` and `nt = [["1/2", "1"]]`, a rotation is accepted
  when signed by `K`, or by `R′` and `K`, and refused when signed by `R′`
  alone — tested through `Kever`, not only `finish`. `incept` and `rotate`
  refuse a key listed twice in `k` or a digest listed twice in `n`: a
  threshold counts places, not holders, so `kt "2"` over `[K, K]` would be met
  by `K` alone. The salt-based `Hab` is unchanged.

  Only `affinidi-keri` changes. `affinidi-keri-crypto`, `-core` and `-db` are
  republished unchanged at 0.5.1, because the crates release in lockstep.

## [0.5.0] - 2026-11-09

### Changed (breaking)

- **These crates no longer turn on `serde_json`'s `preserve_order` for your
  whole build.** They needed it because KERI field order is part of a
  message, and `serde_json::Value` keeps member order only with that feature.
  But cargo unifies features, so depending on these crates changed how
  `serde_json` behaved for every crate a consumer compiled: maps became
  insertion-ordered and every `Value` grew. In a downstream service that
  broke request hashes and page cursors that relied on sorted keys, and
  pushed a task past its 512 KiB worker-stack budget.

  Order is now kept by a type of our own, whatever features `serde_json` was
  built with:

  - `affinidi_keri_core::sad::SadValue` (re-exported as `SadValue`, with
    `SadMap`): an order-preserving JSON value whose read API mirrors
    `serde_json::Value`. Parsing keeps the order the bytes had; serializing
    writes members in that order.
  - `sad!`: build one with `json!` syntax. Interpolated values go through the
    `ToSad` trait, which is deliberately not implemented for
    `serde_json::Value`.
  - `Serder::new`, `Serder::sad`, `Serder::take_sad`, `said::compute_said`,
    `said::verify_said`, `Kever::new_from_parts` and
    `Kever::verify_update_owned` take or return `SadValue`.
    `Serder::from_json_value` is now `Serder::from_sad`.
  - Event structs' `anchors`, `DelegatorAnchors::anchors_at`, and the anchors
    `Hab::interact` and its siblings take are `SadValue`. `Seal::to_sad`
    gives a seal in KERI order.

  To migrate: replace `serde_json::json!` with `affinidi_keri_core::sad!`
  where you build a message, and `serde_json::from_value(serder.sad().clone())`
  with `serder.sad().deserialize_into()`. To read a SAD as a
  `serde_json::Value`, use `SadValue::to_json_value`.

  If your build still needs `preserve_order` for its own reasons, turn it on
  in your own manifest; these crates behave the same either way.

## [0.4.1] - 2026-11-09

### Security

- **A rotation must meet the prior event's next threshold.** Rotation
  signatures were checked only against the rotation's own `kt`, never against
  the `nt` the previous establishment event committed to. A rotation could
  lower its own bar: holding one of three keys pre-committed under `nt: "2"`,
  a rotation declaring `kt: "1"` and signed by that key alone was accepted,
  and moved control of the identifier. All four rotation paths
  (`Kever::update`, `verify_update`, `verify_update_owned`,
  `verify_update_delegated`) now require both thresholds, through one shared
  check.

- **Thresholds are checked against their key lists.** Every establishment
  event's `kt` must be met by `k` (at least 1, at most the key count; a
  weighted threshold must weigh no more keys than there are and be met when
  all sign), and `nt` by `n`. A threshold that can never be met made a key set
  unusable without anything saying so.

### Fixed

- **`nt: "0"` is accepted.** An establishment event with `nt: "0"` and an
  empty `n` commits to no next keys, abandoning the identifier. This is how
  KERI ends one and how `did:webs` deactivates a DID. The 0.1.1 hardening
  refused zero thresholds at the parser, which caught `nt` along with `kt`.
  `Threshold::from_json_value` now parses `"0"`. Key state requires `kt` of
  at least 1, and allows a zero `nt` only beside an empty `n`, and a non-zero
  one only beside a non-empty `n`.

- **Nothing follows an abandoned identifier.** Once the last establishment
  event commits to no next keys, any later rotation, delegated rotation or
  interaction is refused, as keripy refuses it.

### Added

- `KeyState::is_abandoned`, `Threshold::is_zero` and
  `Threshold::check_satisfiable`.

## [0.4.0] - 2026-08-23

An identifier could not be resumed across a process boundary. This adds the
missing half.

### Added

- **`HabState`, `Hab::state` and `Hab::resume`.** `Hab` derives every key
  deterministically from a `Salter`, so the only secret worth protecting is the
  salt — but the salt and the generation counter lived only in memory, and the
  record written by `put_hab` held just `{name, prefix, transferable, code}`.
  There was no loader. A process could hold the entire key event log and still
  be unable to sign the next event, because pre-rotated keys are committed to by
  digest and cannot be recovered from the log.

  `HabState` carries everything needed to resume **except the salt**, so it can
  be persisted wherever the key event log goes while the salt lives wherever the
  application keeps secrets.

  It records the key derivation generations **explicitly** rather than deriving
  them from the counter. That is not redundancy: the relationship is not
  uniform. After inception the current keys sit at `key_gen - 2`; after any
  rotation at `key_gen - 3`, because `rotate` advances the counter by two and
  leaves one index unused. Only the next keys are always at `key_gen - 1`.
  Computing the current keys from the counter yields the right answer straight
  after inception and the wrong one ever after — and since rotations are signed
  by the incoming keys, the mistake would surface only on the first interaction
  after a rotation.

- **Store-free event constructors:** `Hab::incept_event`, `Hab::rotate_event`
  and `Hab::interact_event`, returning a `SignedEvent` (said, raw body,
  signatures, and the composed CESR bytes). For callers that keep the key event
  log somewhere other than a `KeriStore` — a `did:webs` `keri.cesr` artifact,
  say — and which should not have to link LMDB to build an event.

  The existing `incept`, `rotate` and `interact` are unchanged, and delegate.

- **`Habery::resume`**, which reads the stored state and rebuilds an identifier
  given its salt. A `Habery` could previously only manage identifiers incepted
  in the same process.

### Changed

- The record written by `put_hab` at inception is now the full `HabState`.
  Identifiers incepted by an earlier version cannot be resumed — their stored
  record lacks the generation indices.

### Security

- **Dropped `bincode` from the dependency tree** (RUSTSEC-2025-0141: bincode is
  permanently unmaintained). It was never used directly — it arrived through
  `heed`'s default features, which turn on the serde-backed `SerdeBincode`,
  `SerdeJson` and `Serde*` codecs. `affinidi-keri-db` hands LMDB bytes that are
  already encoded and only ever uses the `Str` and `Bytes` codecs, so none of
  those were reachable. `heed` is now taken with `default-features = false`,
  which also drops `serde` and `serde_json` from heed's own graph. No API and
  no on-disk format change: `Str` and `Bytes` are unconditional in
  `heed-types`, and the bytes written are unchanged.

## [0.3.2] - 2026-08-23

### Security

- **Regression tests for the pre-authentication panic fixed in #3.** The ASCII
  guard in `Version::parse_str` sliced `vs[..17]` as a `&str`, which panics when
  byte 17 is not a character boundary — so the check meant to *reject*
  non-ASCII input could crash on it first. `Version::parse` is the first
  function called on every inbound message, before any signature is verified,
  so an unauthenticated peer could crash the process with an 18-byte payload.

  The one-line fix landed in #3. It shipped without a test that reproduces the
  crash: the two existing non-ASCII tests use a payload exactly 17 bytes long,
  so byte 17 is the end of the string and every character boundary aligns. They
  pass with or without the fix. The payload quoted in #3's own description has
  the same problem — it puts byte 17 on a boundary and returns an error either
  way.

  Added `test_parse_multibyte_straddling_the_guard_boundary`, covering 2-, 3-
  and 4-byte characters positioned to span byte 17, and
  `test_parse_every_multibyte_offset_is_rejected`, which walks each width across
  every offset that can overlap the boundary. Both panic without the fix.

## [0.3.1] - 2026-08-23

### Fixed

- **A message could take its length from a different message.** The version
  string is the first field of every KERI and ACDC message, but the scanner
  searched the entire remaining buffer for a protocol tag, and tried `KERI`
  before `ACDC` regardless of where each appeared. Parsing an ACDC in a stream
  that contained a KERI event *anywhere after it* therefore found that later
  event's version string and used its declared size for the ACDC — slicing the
  ACDC to the wrong length and failing the whole stream. Because the declared
  size is what cuts a stream into messages, one message could also steer how
  much of the buffer another was read from.

  The search is now bounded to the first 32 bytes, and the earliest protocol tag
  wins rather than a fixed protocol order.

  Streams of exactly this shape are ordinary — a `did:webs` artifact carrying a
  credential followed by further key events, or any vLEI chain. The published
  conformance artifact hid it only because its ACDC happens to be the last
  message.

## [0.3.0] - 2026-08-23

Delegation is now verified. Building the tests for it surfaced two further
places where the library was self-consistent but disagreed with keripy, both
of which would have rejected every real rotation.

### Added

- **Delegation verification.** `dip` and `drt` events were previously typed but
  never processed: the `di` field naming a delegator is a string the delegated
  identifier writes about itself, and nothing checked it. A delegated event is
  now only accepted if the delegator's own **verified** KEL anchors an event
  seal naming that exact event — its prefix, sequence number and SAID.
  - New `delegation` module: `DelegationProof` (which of the delegator's events
    is claimed to authorise this one, from the seal source couple attached to
    the event), the `DelegatorAnchors` lookup trait, and `verify_delegation`.
  - `Kever::new_delegated` and `Kever::verify_update_delegated`.
  - `KeyState::from_delegated_inception` and `KeyState::apply_delegated_rotation`.
  - `KeyState::delegator` records who the identifier was incepted under, so a
    later `drt` naming a different delegator is refused rather than treated as
    an ordinary rotation.

  A `Kever` tracks one identifier and cannot fetch, let alone verify, another
  one's KEL, so the delegator lookup is supplied by the caller through
  `DelegatorAnchors`. That trait's contract is the security boundary: an
  implementation that returns anchors from an *unverified* KEL makes the whole
  check meaningless while appearing to work. It is documented as such.

### Fixed

- **Rotation signatures were verified against the wrong key set.** A rotation
  is signed by the keys it *installs* — the ones the previous event committed
  to by digest — and possession of those keys is the entire proof of authority
  to rotate. `rot`/`drt` are now verified against the event's own `k` and `kt`;
  `ixn`, which changes no keys, still verifies against the current key state.
  keripy passes `verfers=serder.verfers` for rotations and `verfers=self.verfers`
  for interactions; we passed the current state's keys for both, so we rejected
  every rotation the ecosystem produces and accepted ones it rejects.
  `Hab::rotate` signed with the outgoing keys to match, and now signs with the
  incoming ones.
- **Next-key commitments digested the wrong bytes.** The pre-rotation
  commitment is a digest of the next key's **qb64** form
  (`Diger(ser=signer.verfer.qb64b)` in keripy); we digested the raw key bytes.
  Self-consistent, and therefore invisible, until checked against a commitment
  we had not produced ourselves.
- A delegated identifier is no longer allowed to rotate with a plain `rot`,
  which would let it move out from under its delegator. keripy raises on the
  same condition.
- `Kever::new` and the three update paths now name the delegated entry point
  when handed a `dip` or `drt`, instead of a generic "unexpected ilk".

### Changed

- **Breaking:** `KeyState` gains a `delegator` field and is now
  `#[non_exhaustive]`. Construct it with `KeyState::new` or a `from_*`
  constructor.
- **Breaking:** rotation events signed by the outgoing key set are no longer
  accepted, and next-key commitments are computed over the qb64 key form. KELs
  produced by 0.2.0 that contain a rotation will not verify under 0.3.0.

## [0.2.0] - 2026-08-23

### Fixed

- **KERI 1.x streams were read against the KERI 2.x counter table.** The same
  CESR counter code means different things in the two versions: `-A` is
  controller indexed signatures in 1.x but the attachment-group wrapper in 2.x,
  `-B` is witness signatures in 1.x but controller signatures in 2.x, and so on
  down the table. Every event this library produces carries a `KERI10JSON…`
  version string while its attachments were written and read with the 2.x
  meanings, so streams round-tripped perfectly with themselves and could not
  interoperate with anything else. A real `keri.cesr` artifact parsed to zero
  controller signatures.

  Counter codes are now resolved through `CounterTable`, selected from the
  protocol version in each message's own version string, on both the composing
  and the parsing side so the two cannot drift apart again.

- **`serde_json` is now built with `preserve_order`.** Without it
  `serde_json::Map` is a `BTreeMap`, so any round-trip through `Value`
  re-serializes an event with alphabetically sorted fields. SAIDs and
  signatures are computed over an event's exact bytes, so this silently
  invalidated both — invisibly for events we generated ourselves, because they
  were re-ordered consistently. Verifying a keripy-produced inception event
  failed with `SaidMismatch` until this was enabled. Note that cargo unifies
  features: depending on these crates enables `preserve_order` for `serde_json`
  throughout the consuming build.

### Security

- **Unrecognised attachment groups are no longer silently skipped.** The parser
  used to guess an unknown group's length by walking primitives and hand back
  the bytes as `Attachment::Raw`, which callers matching on signature variants
  ignored — so a message whose signatures sat inside an unparsed group looked
  like a message with no signatures. Strict parsing (the default, used by
  `parse_all` and `parse_next`) now refuses the stream rather than guess a
  length it cannot derive. `parse_all_lenient` / `parse_next_lenient` record
  the group as `Attachment::Unknown` for inspection, and
  `ParsedMessage::has_uninterpreted_attachments` lets a verifier refuse it.
  Direct mode refuses such messages outright.

### Added

- `counter_table` module: `CounterTable` (V1/V2) and `GroupKind`, mapping
  counter codes to meanings in both directions.
- Attachment groups now parsed: attachment-group quadlet wrappers (`-V` in 1.x,
  `-A` in 2.x), which are recursed into rather than treated as opaque; first
  seen replay couples; seal source couples (the delegator anchor on a delegated
  event); and transferable indexed signature groups, exposed as
  `TransIdxSigGroup` — this is what authenticates a `did:webs`
  designated-aliases attestation.
- `ParsedMessage` accessors: `controller_sigs`, `witness_sigs`,
  `seal_source_couples`, `trans_idx_sig_groups`,
  `has_uninterpreted_attachments`.
- `composer::table_for` and `composer::counter_code_for`.
- Conformance test against a real `did:webs` `keri.cesr` artifact produced by
  keripy (`crates/affinidi-keri-core/tests/did_webs_interop.rs`), covering
  stream parsing, end-to-end KEL verification, tamper rejection, and reading
  the designated-aliases attestation. This is the only test in the workspace
  that reads bytes this library did not write.
- Apache-2.0 `LICENSE` and `NOTICE.txt`; per-crate `README.md`; publish
  metadata on every crate.
- GitHub Actions: `ci.yml` (fmt, clippy, test, per-package build, MSRV 1.90,
  `cargo audit`, `cargo deny`, packaging) and `release.yml`, which publishes
  the four crates in dependency order on a `v*` tag.
- `deny.toml`.

### Changed

- **Breaking:** `Attachment` is `#[non_exhaustive]` and `Attachment::Raw` is
  replaced by `Attachment::Unknown { code, count, raw }`.
- **Breaking:** emitted counter codes for KERI 1.x events change to the 1.x
  table — controller signatures `-B` → `-A`, witness signatures `-C` → `-B`,
  non-transferable receipt couples `-D` → `-C`. Streams written by 0.1.x are
  not readable by 0.2.0 and vice versa. Nothing was published under 0.1.x.
- `repository` now points at `github.com/affinidi/affinidi-keri-rs`; it
  previously pointed at an unrelated personal repository URL.
- **`rust-version` raised from 1.90.0 to 1.95.0.** The declared MSRV was
  already unachievable: `affinidi-cesr 0.1.3` requires 1.95.0, so the workspace
  could not build on 1.90.0 and there was no CI to notice. 1.95.0 is also the
  toolchain `affinidi-tdk-rs` pins.
- Dependencies moved to the generation `affinidi-tdk-rs` uses, so that
  consuming these crates from the TDK does not pull in a second copy of the
  curve25519 or elliptic-curve stacks: `ed25519-dalek` 2 → 3 (curve25519-dalek
  4 → 5), `k256`/`p256` 0.13 → 0.14 (elliptic-curve 0.14), `rand` 0.8 → 0.10,
  `sha2` 0.11, `sha3` 0.12, `heed` 0.20 → 0.22, `criterion` 0.5 → 0.8,
  workspace resolver 2 → 3. `blake2` stays on 0.10, which has no release on the
  0.11 `digest` generation. `x25519-dalek` dropped — declared but never used.
- Point compression is now requested explicitly when encoding secp256k1 and
  P-256 public keys. `ecdsa` 0.17 renamed `to_encoded_point` to
  `to_sec1_point`, and `to_sec1_bytes()` follows each curve's
  `PointCompression` default, which is compressed for k256 but uncompressed for
  p256 — the CESR codes in use are all 33-byte compressed points.

## [0.1.3] - 2026-04-09

### Security

- **[HIGH]** Reject non-ASCII bytes in KERI version string parsing (`Version::parse_str`). The KERI spec requires version strings to be pure ASCII, but the parser only validated UTF-8. Crafted multi-byte UTF-8 sequences crossing fixed byte-offset slice boundaries caused a panic, enabling unauthenticated remote denial of service.
- **[HIGH]** Reject non-ASCII bytes in CESR attachment parsing (`parser.rs`). The CESR parser converted attacker-controlled bytes to `&str` via UTF-8 validation, then used fixed byte-offset slicing. Multi-byte UTF-8 characters at slice boundaries caused panics. Added ASCII guards in `parse_attachments`, `parse_indexed_sigs`, `parse_receipt_couples`, and `skip_counted_primitives`.

## [0.1.2] - 2026-04-03

### Security

- **[CRITICAL]** Add prefix derivation validation in `Kever::new` and `Kever::new_from_parts`. Self-addressing prefixes must match the event SAID (`i == d`), and basic prefixes must match the first public key. Previously, an attacker could set `"i"` to a victim's prefix while `"d"` is the attacker's own SAID — SAID verification would pass but the prefix was unchecked.
- **[HIGH]** Reject duplicate inceptions in direct mode. Replaying an inception event for an already-established prefix is now rejected, preventing KEL overwrites.
- **[HIGH]** Judge refuses further events once a prefix is flagged as duplicitous. Previously, events continued to be processed, growing the DEL without verification purpose.
- **[HIGH]** Add DEL size limits in Judge: 100 entries per prefix, 10,000 total. Prevents unbounded memory growth from sustained duplicity attacks.

### Added

- Benchmarks for KEL processing (`kel_benchmarks`) and history replay (`bench_history` example).
- `Kever::new_from_parts` and `Kever::verify_update_owned` for zero-clone event verification.
- `Kever::verify_witness_receipts_static` for verifying receipts without a mutable kever reference.
- `Serder::take_sad` for owned SAD consumption.
- `KeriStore::store_event` to consolidate event, KEL, first-seen, and signature writes into a single transaction.
- Regression tests for spoofed prefix attack, basic prefix mismatch, duplicate inception rejection, and post-duplicity event rejection.

### Fixed

- `rot`/`ixn`/`drt` events for unknown prefixes were persisted to the store without verification. Store writes now only happen after successful verification.

### Changed

- `process_parsed` takes `ParsedMessage` by value instead of by reference, enabling owned SAD consumption without cloning.
- Consolidated individual `put_event`/`append_kel`/`put_first_seen`/`put_signatures` calls in `direct.rs` into single `store_event` calls.

### Removed

- `affinidi-cesr` crate removed from the workspace (functionality consolidated elsewhere).

## [0.1.1] - 2026-04-02

### Security

- **[CRITICAL]** Add SAID verification to all Kever event processing paths (`new`, `new_from_parts`, `update`, `verify_update`, `verify_update_owned`). Previously, event contents could be tampered with after SAID computation without detection.
- **[CRITICAL]** Use constant-time comparison (`subtle::ConstantTimeEq`) for digest verification in `Diger::verify()` and prefix verification in `Prefixer::verify_basic()`/`verify_self_addressing()`. Previously used `==` which leaks timing information.
- **[CRITICAL]** Fix integer overflow in weighted threshold calculation (`threshold.rs`). Attacker-crafted weights with large denominators could overflow `u64` arithmetic, bypassing signature thresholds. Now uses checked arithmetic.
- **[CRITICAL]** Add next-key commitment verification in `KeyState::apply_rotation()`. Rotation keys are now hashed and verified against the prior establishment event's next-key digests, enforcing KERI's pre-rotation security guarantee.
- **[HIGH]** Fix state-before-persist ordering in direct mode. `apply_verified_update()` now runs after `store_event()`, preventing in-memory/storage divergence on DB write failure.
- **[HIGH]** Validate backer threshold against backer count in `from_inception()` and `apply_rotation()`. Prevents setting an unsatisfiable witness threshold.
- **[HIGH]** Remove `Clone` from `Signer` and `ZeroVec`. Cloning a `Signer` previously created an unzeroized copy of private key material in memory.
- **[HIGH]** `KeyEvent::sn()` now returns `Result` instead of silently masking parse failures as sequence number 0 via `unwrap_or(0)`.
- **[HIGH]** Remove non-atomic default `store_event`/`store_event_with_hab` from `KeriStore` trait. Implementations must now provide their own atomic transaction logic.
- **[HIGH]** Add escrow size limits (10K total entries, 16 per key, 4096 witness receipts per entry) to prevent memory exhaustion.
- **[HIGH]** Reject zero signing thresholds at parse time (`kt: "0"`) and as defense-in-depth in `is_satisfied()`. Previously, a zero threshold was always satisfied regardless of signatures.
- **[HIGH]** Add parser allocation bounds: hard cap of 4096 primitives per attachment group plus data-length sanity checks before `Vec::with_capacity(count)`. Prevents OOM from malicious CESR counter values.
- **[MEDIUM]** Sanitize crypto error messages in `Verfer` and `Signer` to avoid leaking internal library details.
- **[MEDIUM]** Document missing delegation seal verification (TODO) and volatile judge duplicity state (TODO).

### Changed

- `affinidi-cesr` dependency now loaded from crates.io (`0.1.0`) instead of a local path.
- Added `subtle = "2"` as a workspace dependency for constant-time operations.

## [0.1.0] - 2026-03-04

### Added

- Initial workspace setup with four crates: `affinidi-keri`, `affinidi-keri-core`, `affinidi-keri-crypto`, `affinidi-keri-db`.
- KERI event lifecycle: inception (`icp`/`dip`), rotation (`rot`/`drt`), interaction (`ixn`), and receipt (`rct`) processing.
- `Kever` for key state tracking and controller signature verification.
- `Serder` for KERI event serialization/deserialization with SAID verification.
- `Hab` (Habitat) for managing local KERI identifiers.
- `Habery` for multi-habitat management.
- Direct mode message processing (`direct.rs`) with witness receipt verification.
- KERI Judge with duplicity detection for identifying conflicting key event logs.
- LMDB-backed persistent storage implementing the `KeriStore` trait.
- Cryptographic primitives: `Signer`, `Verfer`, `Diger`, `Prefixer`, `Salter`, `Siger`, `Cigar`.
- CESR codec with Matter, Indexer, and Counter support.
- Event composition with configurable serialization (JSON, CBOR, MessagePack).
- Weighted and fractional threshold support for multi-sig.
- Escrow management for out-of-order and partially witnessed events.
- SAID (Self-Addressing Identifier) computation and verification.
- Parser for KERI message streams with attachment group handling.
- Example demos: credential workflow, witness interaction, and judge duplicity detection.
- Witness integration tests.
- README with architecture overview and demo instructions.
