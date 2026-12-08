//! KERI Judge with duplicity detection.
//!
//! A Judge enforces the **first-seen policy**: for each `(prefix, sn)` pair it
//! remembers the SAID of the first valid event it processed.  If a second,
//! different-but-valid event arrives at the same `(prefix, sn)`, the Judge
//! records the evidence in the Duplicitous Event Log (DEL) and, if the
//! conflicting event is signed by the identifier's current keys, flags the
//! prefix as **duplicitous**. Flags and evidence are persisted in the store,
//! so a restarted Judge keeps its verdicts.
//!
//! A conflicting event signed only by keys a later establishment event
//! retired is recorded, but flags nothing: anyone who obtained a retired key
//! can make one, and rotating away from a compromised key (KERI recovery)
//! must not leave its holder able to brand the identifier duplicitous.

use std::collections::{HashMap, HashSet};

use affinidi_keri_core::kever::Kever;
use affinidi_keri_core::parser::{self, ParsedMessage};
use affinidi_keri_db::{DuplicityRecord, KeriStore};

use crate::direct::{self, ProcessResult};
use crate::error::KeriError;

/// The trust verdict for a prefix as determined by the Judge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The prefix has a consistent, verified KEL.
    Trusted,
    /// The prefix has been caught producing conflicting events.
    Duplicitous,
    /// The Judge has not yet seen any events for this prefix.
    Unknown,
}

/// Evidence of duplicity: two different valid events at the same `(prefix, sn)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicityEvidence {
    /// The identifier prefix that committed duplicity.
    pub prefix: String,
    /// The sequence number at which the conflict occurred.
    pub sn: u64,
    /// The SAID of the first-seen event.
    pub first_seen_said: String,
    /// The SAID of the conflicting event.
    pub duplicitous_said: String,
    /// The raw serialized event body of the first-seen event.
    pub first_seen_event: Vec<u8>,
    /// The raw serialized event body of the conflicting event.
    pub duplicitous_event: Vec<u8>,
    /// The conflicting event is signed only by keys a later establishment
    /// event retired: evidence, but the prefix is not flagged.
    pub retired_keys: bool,
}

impl From<DuplicityRecord> for DuplicityEvidence {
    fn from(r: DuplicityRecord) -> Self {
        Self {
            prefix: r.prefix,
            sn: r.sn,
            first_seen_said: r.first_seen_said,
            duplicitous_said: r.duplicitous_said,
            first_seen_event: r.first_seen_event,
            duplicitous_event: r.duplicitous_event,
            retired_keys: r.retired_keys,
        }
    }
}

impl From<&DuplicityEvidence> for DuplicityRecord {
    fn from(e: &DuplicityEvidence) -> Self {
        Self {
            prefix: e.prefix.clone(),
            sn: e.sn,
            first_seen_said: e.first_seen_said.clone(),
            duplicitous_said: e.duplicitous_said.clone(),
            first_seen_event: e.first_seen_event.clone(),
            duplicitous_event: e.duplicitous_event.clone(),
            retired_keys: e.retired_keys,
        }
    }
}

/// The result of submitting a message to the Judge.
#[derive(Debug)]
pub enum JudgeResult {
    /// The event was accepted (first-seen at this `(prefix, sn)`, or a
    /// rotation that supersedes interaction events, KERI recovery).
    Accepted(ProcessResult),
    /// The event is an idempotent replay of an already-accepted event.
    DuplicateAccepted,
    /// The event is valid, conflicts with the first-seen event, and is signed
    /// by the identifier's current keys: duplicity. The prefix is flagged.
    DuplicityDetected(DuplicityEvidence),
    /// The event is valid at its sequence number and conflicts with the
    /// first-seen event, but is signed only by keys a later establishment
    /// event retired. The evidence is recorded; the prefix is not flagged
    /// and the event is not accepted.
    RetiredKeyFork(DuplicityEvidence),
}

/// Maximum number of duplicity evidence entries per prefix, of each kind
/// (signed by current keys, or by retired ones).
///
/// Once this many entries of a kind exist for a given prefix, further
/// evidence of that kind for the prefix is dropped. This bounds memory even
/// if many distinct conflicting events are generated before the early-exit
/// check fires, and forks by retired keys, which do not stop the prefix's
/// events, cannot crowd out the evidence of a later duplicity.
const MAX_DEL_PER_PREFIX: usize = 100;

/// Maximum total duplicity evidence entries across all prefixes.
///
/// Provides a hard upper bound on memory regardless of how many distinct
/// prefixes produce duplicity. [`Judge::new`] loads at most this many.
const MAX_DEL_TOTAL: usize = 10_000;

/// A KERI Judge that enforces the first-seen policy and detects duplicity.
///
/// Every prefix with an entry in `del` that is not by retired keys is in
/// `duplicitous`; a prefix can be flagged without evidence once the DEL caps
/// are reached. All mutations go
/// through [`record_duplicity`](Self::record_duplicity), which persists the
/// flag and the evidence through [`KeriStore::put_duplicity`];
/// [`Judge::new`] loads them back.
///
/// Once a prefix is flagged as duplicitous, the Judge refuses to process
/// further events for it — the identifier is considered "dead" per the KERI
/// spec's duplicity handling rules.
///
/// Key state (`kevers`) is rebuilt from the store's KEL, re-verified, the
/// first time a prefix is touched, so a restarted Judge verifies events
/// exactly as before and never accepts an event it has not verified. A
/// conflicting event is verified against the key state at its own sequence
/// number. After the last establishment event that is the current key state,
/// at hand; before it, the key states earlier establishment events installed
/// are rebuilt from the KEL once per establishment event, not per request.
pub struct Judge {
    store: Box<dyn KeriStore>,
    kevers: HashMap<String, Kever>,
    /// Per prefix, the key states later establishment events closed (see
    /// [`direct::establishment_periods`]), with the SAID of the last
    /// establishment event they were built under.
    periods: HashMap<String, (String, Vec<Kever>)>,
    duplicitous: HashSet<String>,
    del: Vec<DuplicityEvidence>,
}

impl Judge {
    /// Create a Judge backed by the given store, loading the duplicity flags
    /// and evidence an earlier Judge persisted there.
    ///
    /// # Errors
    /// Returns `KeriError` if the persisted duplicity state cannot be read: a
    /// Judge that might have forgotten a verdict is not started.
    pub fn new(store: Box<dyn KeriStore>) -> Result<Self, KeriError> {
        let mut duplicitous: HashSet<String> = store.list_duplicitous()?.into_iter().collect();
        let del: Vec<DuplicityEvidence> = store
            .get_duplicity_records(MAX_DEL_TOTAL)?
            .into_iter()
            .map(DuplicityEvidence::from)
            .collect();
        // `put_duplicity` writes both together; keep the invariant even for a
        // store that does not.
        duplicitous.extend(
            del.iter()
                .filter(|e| !e.retired_keys)
                .map(|e| e.prefix.clone()),
        );
        Ok(Self {
            store,
            kevers: HashMap::new(),
            periods: HashMap::new(),
            duplicitous,
            del,
        })
    }

    /// Process an incoming message, enforcing the first-seen policy.
    ///
    /// 1. Pre-parse to extract prefix, sn, said, ilk.
    /// 2. For `rct` messages: pass through to `direct::process_parsed`.
    /// 3. Check `store.get_first_seen(prefix, sn)`:
    ///    - `None` → delegate to `direct::process_parsed`, return `Accepted`.
    ///    - `Some(same_said)` → idempotent replay, return `DuplicateAccepted`.
    ///    - `Some(different_said)` → a rotation that validly supersedes
    ///      interaction events (KERI recovery) is accepted; otherwise verify
    ///      the new event against the key state at its sequence number, and
    ///      if valid, record duplicity evidence. Signed by the current keys,
    ///      the prefix is flagged (`DuplicityDetected`); signed only by keys
    ///      a later establishment event retired, it is not
    ///      (`RetiredKeyFork`).
    pub fn process(&mut self, data: &[u8]) -> Result<JudgeResult, KeriError> {
        // Parse once — reused for both inspection and processing.
        let (parsed, _consumed) = parser::parse_next(data)?;

        let prefix = parsed.serder.prefix()?;
        let sn = parsed.serder.sn()?;
        let said = parsed.serder.said()?;
        let ilk = parsed.serder.ilk()?;

        // Rebuild this prefix's key state from the stored KEL on first touch
        // (an empty map after a restart), so every path below verifies
        // against it.
        direct::ensure_kever(&prefix, self.store.as_ref(), &mut self.kevers)?;

        // Receipts don't affect key state — just pass through; direct mode
        // verifies them against the receipted event.
        if ilk == "rct" {
            let result = direct::process_parsed(parsed, self.store.as_ref(), &mut self.kevers)?;
            return Ok(JudgeResult::Accepted(result));
        }

        // Once a prefix is flagged as duplicitous, refuse all further events.
        // The identifier is considered "dead" — accepting more events would
        // only grow the DEL and serve no verification purpose.
        if self.duplicitous.contains(&prefix) {
            return Err(KeriError::Core(affinidi_keri_core::CoreError::Validation(
                format!("prefix '{prefix}' is duplicitous — refusing further events"),
            )));
        }

        // The first-seen decision below keys on the message's own `d`, so it
        // must be the body's real SAID before it is trusted.
        affinidi_keri_core::said::verify_said(parsed.serder.sad(), "d", "E", parsed.serder.kind())?;

        // Check the first-seen log BEFORE calling process_parsed,
        // because LMDB put is an upsert that would silently overwrite.
        // An entry above the verified key state's sequence number is one a
        // superseding rotation replaced (left by a store written before
        // `store_event` dropped them): it is not part of the log.
        let tip = self.kevers.get(&prefix).map(Kever::sn);
        let first_seen = match self.store.get_first_seen(&prefix, sn)? {
            Some(_) if tip.is_some_and(|tip| sn > tip) => None,
            first_seen => first_seen,
        };

        match first_seen {
            None => {
                // No prior event at this (prefix, sn) — accept normally.
                let result = direct::process_parsed(parsed, self.store.as_ref(), &mut self.kevers)?;
                Ok(JudgeResult::Accepted(result))
            }
            Some(ref existing_said) if existing_said == &said => {
                // Same SAID — idempotent replay, nothing to do.
                Ok(JudgeResult::DuplicateAccepted)
            }
            Some(_) if self.store.get_event(&said)?.is_some() => {
                // An event this Judge accepted before and a recovery
                // superseded since (only accepted events are stored, and the
                // SAID was verified above): a replay, not a conflict.
                Ok(JudgeResult::DuplicateAccepted)
            }
            Some(_) if ilk == "rot" && self.supersedes(&parsed) => {
                // A rotation that supersedes interaction events after the
                // last establishment event is KERI recovery, not duplicity.
                let result = direct::process_parsed(parsed, self.store.as_ref(), &mut self.kevers)?;
                Ok(JudgeResult::Accepted(result))
            }
            Some(ref existing_said) => {
                // Different SAID at the same (prefix, sn) — potential duplicity.
                // Verify the new event independently to confirm it's valid
                // (not just a corrupt/forged message).
                self.verify_for_duplicity(&parsed, existing_said)
            }
        }
    }

    /// Whether `parsed`, a rotation at or below the current sequence number,
    /// validly supersedes interaction events of the current key state.
    fn supersedes(&self, parsed: &ParsedMessage) -> bool {
        self.kevers
            .get(&parsed.serder.prefix().unwrap_or_default())
            .is_some_and(|kever| {
                kever
                    .verify_update(&parsed.serder, parsed.controller_sigs())
                    .is_ok()
            })
    }

    /// Verify a conflicting event independently to confirm genuine duplicity.
    ///
    /// An update is verified as the next event of the KEL as it stood before
    /// it: the key state after the event at `sn - 1`. The current key state
    /// would refuse a fork signed by keys a later rotation retired, and the
    /// evidence would go unrecorded. Whether it flags the prefix depends on
    /// who signed it: the current keys (duplicity), or only retired ones
    /// (evidence only).
    fn verify_for_duplicity(
        &mut self,
        parsed: &ParsedMessage,
        existing_said: &str,
    ) -> Result<JudgeResult, KeriError> {
        let serder = &parsed.serder;
        let prefix = serder.prefix()?;
        let sn = serder.sn()?;
        let said = serder.said()?;
        let ilk = serder.ilk()?;

        let controller_sigs = direct::extract_controller_sigs(&parsed.attachments);
        let current = self
            .kevers
            .get(&prefix)
            .ok_or_else(|| KeriError::NotFound(format!("no KEL for prefix {prefix}")))?;

        // Trial-verify the new event without committing to the store.
        match ilk.as_str() {
            "icp" => {
                let verfers = direct::verfers_from_serder(serder)?;

                // Kever::new verifies signatures — if it succeeds the event is valid.
                Kever::new(serder, &controller_sigs, &verfers)?;
            }
            "rot" | "ixn" => {
                let before = sn.checked_sub(1).ok_or_else(|| {
                    KeriError::Core(affinidi_keri_core::CoreError::Validation(format!(
                        "{ilk} at sn 0 for {prefix}"
                    )))
                })?;
                // After the last establishment event the state is the current
                // one, at hand. Only before it are earlier key states needed.
                let base = match current.at(before) {
                    Ok(base) => base,
                    Err(_) => self.key_state_at(&prefix, before)?,
                };
                base.verify_update(serder, &controller_sigs)?;
            }
            _ => {
                // Direct mode accepts no delegated KEL (`dip`), so a `dip` or
                // `drt` never has a first-seen event to conflict with.
                return Err(KeriError::Config(format!(
                    "unexpected ilk for duplicity check: {ilk}"
                )));
            }
        }

        // The new event is valid at its sequence number. If the current keys
        // signed it, the controller as it now stands made two events at one
        // sequence number: duplicity. If not, its keys were retired by a
        // later establishment event, and whoever holds one of those (a thief,
        // after a recovery rotation) could have made it.
        let current = self
            .kevers
            .get(&prefix)
            .ok_or_else(|| KeriError::NotFound(format!("no KEL for prefix {prefix}")))?;
        let retired_keys = current.verify_sigs(serder.raw(), &controller_sigs).is_err();

        let first_seen_event = self.store.get_event(existing_said)?.ok_or_else(|| {
            KeriError::NotFound(format!(
                "first-seen event {existing_said} missing from store"
            ))
        })?;

        let evidence = self.record_duplicity(DuplicityEvidence {
            prefix: prefix.clone(),
            sn,
            first_seen_said: existing_said.to_string(),
            duplicitous_said: said,
            first_seen_event,
            duplicitous_event: serder.raw().to_vec(),
            retired_keys,
        })?;
        Ok(if retired_keys {
            JudgeResult::RetiredKeyFork(evidence)
        } else {
            JudgeResult::DuplicityDetected(evidence)
        })
    }

    /// The key state of `prefix` after the event at `sn`, which is before
    /// its last establishment event: from the key states earlier
    /// establishment events closed, rebuilt from the stored KEL once per
    /// last establishment event and kept.
    fn key_state_at(&mut self, prefix: &str, sn: u64) -> Result<Kever, KeriError> {
        let last_est = self
            .kevers
            .get(prefix)
            .map(|k| k.state().said.clone())
            .ok_or_else(|| KeriError::NotFound(format!("no KEL for prefix {prefix}")))?;
        if self
            .periods
            .get(prefix)
            .is_none_or(|(est, _)| *est != last_est)
        {
            let periods = direct::establishment_periods(prefix, self.store.as_ref())?;
            self.periods
                .insert(prefix.to_string(), (last_est.clone(), periods));
        }
        let (_, periods) = &self.periods[prefix];
        // Periods are in order and each ends where the next begins: the first
        // that reaches `sn` holds it.
        let at = periods.partition_point(|p| p.sn() < sn);
        let period = periods
            .get(at)
            .ok_or_else(|| KeriError::NotFound(format!("no key state of {prefix} at sn {sn}")))?;
        Ok(period.at(sn)?)
    }

    /// Record duplicity evidence and, unless it is of a fork by retired keys,
    /// flag the prefix, in memory and in the store.
    ///
    /// The prefix is flagged in memory first, so a failed store write still
    /// leaves this Judge refusing it. Evidence is only recorded if both the
    /// per-prefix and global caps have not been reached; a prefix with
    /// evidence by its current keys is always flagged.
    fn record_duplicity(
        &mut self,
        evidence: DuplicityEvidence,
    ) -> Result<DuplicityEvidence, KeriError> {
        if !evidence.retired_keys {
            self.duplicitous.insert(evidence.prefix.clone());
        }

        let prefix_count = self
            .del
            .iter()
            .filter(|e| e.prefix == evidence.prefix && e.retired_keys == evidence.retired_keys)
            .count();
        let known = self.del.iter().any(|e| {
            e.prefix == evidence.prefix
                && e.sn == evidence.sn
                && e.duplicitous_said == evidence.duplicitous_said
        });
        let keep = !known && self.del.len() < MAX_DEL_TOTAL && prefix_count < MAX_DEL_PER_PREFIX;

        let record = keep.then(|| DuplicityRecord::from(&evidence));
        // Without a record the store call only flags the prefix, which
        // evidence by retired keys must not do.
        if record.is_some() || !evidence.retired_keys {
            self.store
                .put_duplicity(&evidence.prefix, record.as_ref())?;
        }
        if keep {
            self.del.push(evidence.clone());
        }
        Ok(evidence)
    }

    /// Return the trust verdict for a prefix.
    pub fn verdict(&self, prefix: &str) -> Verdict {
        if self.duplicitous.contains(prefix) {
            Verdict::Duplicitous
        } else if self.kevers.contains_key(prefix) {
            Verdict::Trusted
        } else {
            Verdict::Unknown
        }
    }

    /// Check whether a prefix has been flagged as duplicitous.
    pub fn is_duplicitous(&self, prefix: &str) -> bool {
        self.duplicitous.contains(prefix)
    }

    /// Return all duplicity evidence for a given prefix.
    pub fn evidence_for(&self, prefix: &str) -> Vec<&DuplicityEvidence> {
        self.del.iter().filter(|e| e.prefix == prefix).collect()
    }

    /// Return the full Duplicitous Event Log.
    pub fn del(&self) -> &[DuplicityEvidence] {
        &self.del
    }

    /// Return the Judge's kever map.
    pub fn kevers(&self) -> &HashMap<String, Kever> {
        &self.kevers
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::InceptionConfig;
    use crate::hab::Hab;
    use affinidi_keri_db::lmdb::LmdbStore;

    fn temp_store() -> Box<LmdbStore> {
        let dir = tempfile::tempdir().unwrap();
        Box::new(LmdbStore::open(dir.path()).unwrap())
    }

    /// Helper: create a Hab with the given salt in its own store, returning
    /// the Hab, inception message, and the store (kept alive).
    fn make_hab(name: &str, salt: [u8; 16]) -> (Hab, Vec<u8>, Box<LmdbStore>) {
        let store = temp_store();
        let config = InceptionConfig::builder().salt(salt.to_vec()).build();
        let (hab, msg) = Hab::incept(name, &config, store.as_ref()).unwrap();
        (hab, msg, store)
    }

    #[test]
    fn test_judge_accepts_inception() {
        let (_, icp_msg, _hab_store) = make_hab("alice", [0x01; 16]);

        let judge_store = temp_store();
        let mut judge = Judge::new(judge_store).unwrap();

        match judge.process(&icp_msg).unwrap() {
            JudgeResult::Accepted(r) => {
                assert_eq!(r.ilk, "icp");
                assert_eq!(r.sn, 0);
            }
            other => panic!("expected Accepted, got {other:?}"),
        }
    }

    #[test]
    fn test_judge_accepts_interaction() {
        let (mut hab, icp_msg, hab_store) = make_hab("alice", [0x01; 16]);

        let anchor = affinidi_keri_core::sad!({"d": "ETestDigest_____________________________"});
        let ixn_msg = hab.interact(&[anchor], hab_store.as_ref()).unwrap();

        let judge_store = temp_store();
        let mut judge = Judge::new(judge_store).unwrap();

        // Process inception first
        judge.process(&icp_msg).unwrap();

        // Process interaction
        match judge.process(&ixn_msg).unwrap() {
            JudgeResult::Accepted(r) => {
                assert_eq!(r.ilk, "ixn");
                assert_eq!(r.sn, 1);
            }
            other => panic!("expected Accepted, got {other:?}"),
        }
    }

    #[test]
    fn test_judge_detects_duplicity() {
        // Two Habs with identical salt → same prefix and keys.
        let (mut hab1, icp_msg, hab1_store) = make_hab("hab1", [0xDE; 16]);
        let (mut hab2, _, hab2_store) = make_hab("hab2", [0xDE; 16]);

        // Sanity: same prefix
        assert_eq!(hab1.prefix(), hab2.prefix());

        // Each produces a different ixn at sn=1
        let anchor_a = affinidi_keri_core::sad!({"d": "EAnchorA_document_hash_AAAAAAAAAAAAA"});
        let anchor_b = affinidi_keri_core::sad!({"d": "EAnchorB_document_hash_BBBBBBBBBBBBB"});
        let ixn_a = hab1.interact(&[anchor_a], hab1_store.as_ref()).unwrap();
        let ixn_b = hab2.interact(&[anchor_b], hab2_store.as_ref()).unwrap();

        let judge_store = temp_store();
        let mut judge = Judge::new(judge_store).unwrap();

        // Judge accepts inception
        judge.process(&icp_msg).unwrap();

        // Judge accepts first ixn
        match judge.process(&ixn_a).unwrap() {
            JudgeResult::Accepted(r) => assert_eq!(r.sn, 1),
            other => panic!("expected Accepted, got {other:?}"),
        }

        // Judge detects duplicity on second ixn
        match judge.process(&ixn_b).unwrap() {
            JudgeResult::DuplicityDetected(ev) => {
                assert_eq!(ev.prefix, hab1.prefix());
                assert_eq!(ev.sn, 1);
                assert_ne!(ev.first_seen_said, ev.duplicitous_said);
            }
            other => panic!("expected DuplicityDetected, got {other:?}"),
        }
    }

    #[test]
    fn test_judge_idempotent_replay() {
        let (_, icp_msg, _hab_store) = make_hab("alice", [0x01; 16]);

        let judge_store = temp_store();
        let mut judge = Judge::new(judge_store).unwrap();

        // First time → accepted
        judge.process(&icp_msg).unwrap();

        // Second time → duplicate accepted
        match judge.process(&icp_msg).unwrap() {
            JudgeResult::DuplicateAccepted => {}
            other => panic!("expected DuplicateAccepted, got {other:?}"),
        }
    }

    #[test]
    fn test_judge_verdict_transitions() {
        let (mut hab1, icp_msg, hab1_store) = make_hab("hab1", [0xDE; 16]);
        let (mut hab2, _, hab2_store) = make_hab("hab2", [0xDE; 16]);
        let prefix = hab1.prefix().to_string();

        let judge_store = temp_store();
        let mut judge = Judge::new(judge_store).unwrap();

        // Before any events
        assert_eq!(judge.verdict(&prefix), Verdict::Unknown);

        // After inception
        judge.process(&icp_msg).unwrap();
        assert_eq!(judge.verdict(&prefix), Verdict::Trusted);

        // After duplicity
        let anchor_a = affinidi_keri_core::sad!({"d": "EAnchorA_document_hash_AAAAAAAAAAAAA"});
        let anchor_b = affinidi_keri_core::sad!({"d": "EAnchorB_document_hash_BBBBBBBBBBBBB"});
        let ixn_a = hab1.interact(&[anchor_a], hab1_store.as_ref()).unwrap();
        let ixn_b = hab2.interact(&[anchor_b], hab2_store.as_ref()).unwrap();

        judge.process(&ixn_a).unwrap();
        judge.process(&ixn_b).unwrap();
        assert_eq!(judge.verdict(&prefix), Verdict::Duplicitous);
    }

    #[test]
    fn test_judge_evidence_retrieval() {
        let (mut hab1, icp_msg, hab1_store) = make_hab("hab1", [0xDE; 16]);
        let (mut hab2, _, hab2_store) = make_hab("hab2", [0xDE; 16]);
        let prefix = hab1.prefix().to_string();

        let judge_store = temp_store();
        let mut judge = Judge::new(judge_store).unwrap();

        judge.process(&icp_msg).unwrap();

        let anchor_a = affinidi_keri_core::sad!({"d": "EAnchorA_document_hash_AAAAAAAAAAAAA"});
        let anchor_b = affinidi_keri_core::sad!({"d": "EAnchorB_document_hash_BBBBBBBBBBBBB"});
        let ixn_a = hab1.interact(&[anchor_a], hab1_store.as_ref()).unwrap();
        let ixn_b = hab2.interact(&[anchor_b], hab2_store.as_ref()).unwrap();

        judge.process(&ixn_a).unwrap();
        judge.process(&ixn_b).unwrap();

        // evidence_for returns the right entries
        let evidence = judge.evidence_for(&prefix);
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].sn, 1);
        assert!(!evidence[0].first_seen_event.is_empty());
        assert!(!evidence[0].duplicitous_event.is_empty());

        // DEL has the same entry
        assert_eq!(judge.del().len(), 1);

        // An unrelated prefix has no evidence
        assert!(
            judge
                .evidence_for("ENonExistent________________________________")
                .is_empty()
        );
    }

    /// Regression test: once a prefix is flagged as duplicitous, further events
    /// from that prefix are rejected and the DEL does not grow.
    #[test]
    fn test_judge_rejects_events_after_duplicity() {
        let (mut hab1, icp_msg, hab1_store) = make_hab("hab1", [0xDE; 16]);
        let (mut hab2, _, hab2_store) = make_hab("hab2", [0xDE; 16]);

        let judge_store = temp_store();
        let mut judge = Judge::new(judge_store).unwrap();

        judge.process(&icp_msg).unwrap();

        // Trigger duplicity at sn=1
        let ixn_a = hab1
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAnchorA_document_hash_AAAAAAAAAAAAA"})],
                hab1_store.as_ref(),
            )
            .unwrap();
        let ixn_b = hab2
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAnchorB_document_hash_BBBBBBBBBBBBB"})],
                hab2_store.as_ref(),
            )
            .unwrap();

        judge.process(&ixn_a).unwrap();
        judge.process(&ixn_b).unwrap();
        assert_eq!(judge.del().len(), 1);

        // Further events from either fork must be rejected
        let ixn_c = hab1
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAnchorC_document_hash_CCCCCCCCCCCCC"})],
                hab1_store.as_ref(),
            )
            .unwrap();
        let result = judge.process(&ixn_c);
        assert!(result.is_err(), "events after duplicity must be rejected");

        // DEL must not have grown
        assert_eq!(judge.del().len(), 1);
    }

    /// Regression (RL-02): after a restart the Judge returned `Accepted` for
    /// an unsigned ixn because it held no key state for the prefix.
    #[test]
    fn test_judge_restart_rebuilds_key_state_and_refuses_unsigned_events() {
        let (mut hab, icp_msg, hab_store) = make_hab("alice", [0x01; 16]);
        let anchor = affinidi_keri_core::sad!({"d": "ETestDigest_____________________________"});
        let ixn_msg = hab.interact(&[anchor], hab_store.as_ref()).unwrap();
        let unsigned_ixn = affinidi_keri_core::serder::Serder::from_raw(&ixn_msg)
            .unwrap()
            .raw()
            .to_vec();

        let dir = tempfile::tempdir().unwrap();
        {
            let mut judge = Judge::new(Box::new(LmdbStore::open(dir.path()).unwrap())).unwrap();
            judge.process(&icp_msg).unwrap();
        }

        // Restart over the same store.
        let mut judge = Judge::new(Box::new(LmdbStore::open(dir.path()).unwrap())).unwrap();
        assert!(judge.process(&unsigned_ixn).is_err());
        assert_eq!(judge.verdict(hab.prefix()), Verdict::Trusted);
        assert!(matches!(
            judge.process(&icp_msg).unwrap(),
            JudgeResult::DuplicateAccepted
        ));
        match judge.process(&ixn_msg).unwrap() {
            JudgeResult::Accepted(r) => assert_eq!(r.sn, 1),
            other => panic!("expected Accepted, got {other:?}"),
        }
        assert_eq!(judge.kevers()[hab.prefix()].sn(), 1);
    }

    /// A rot/ixn for a prefix the Judge has never seen is an error, not
    /// `Accepted`.
    #[test]
    fn test_judge_refuses_update_for_unknown_prefix() {
        let (mut hab, _icp, hab_store) = make_hab("alice", [0x01; 16]);
        let anchor = affinidi_keri_core::sad!({"d": "ETestDigest_____________________________"});
        let ixn_msg = hab.interact(&[anchor], hab_store.as_ref()).unwrap();

        let mut judge = Judge::new(temp_store()).unwrap();
        assert!(judge.process(&ixn_msg).is_err());
        assert_eq!(judge.verdict(hab.prefix()), Verdict::Unknown);
    }
    /// Regression (KERI-03): the duplicity verdict and the DEL were held only
    /// in memory and lost on restart.
    #[test]
    fn test_judge_duplicity_survives_restart() {
        let (mut hab1, icp_msg, hab1_store) = make_hab("hab1", [0xDE; 16]);
        let (mut hab2, _, hab2_store) = make_hab("hab2", [0xDE; 16]);
        let prefix = hab1.prefix().to_string();
        let ixn_a = hab1
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAnchorA_document_hash_AAAAAAAAAAAAA"})],
                hab1_store.as_ref(),
            )
            .unwrap();
        let ixn_b = hab2
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAnchorB_document_hash_BBBBBBBBBBBBB"})],
                hab2_store.as_ref(),
            )
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let evidence = {
            let mut judge = Judge::new(Box::new(LmdbStore::open(dir.path()).unwrap())).unwrap();
            judge.process(&icp_msg).unwrap();
            judge.process(&ixn_a).unwrap();
            match judge.process(&ixn_b).unwrap() {
                JudgeResult::DuplicityDetected(ev) => ev,
                other => panic!("expected DuplicityDetected, got {other:?}"),
            }
        };

        let mut judge = Judge::new(Box::new(LmdbStore::open(dir.path()).unwrap())).unwrap();
        assert!(judge.is_duplicitous(&prefix));
        assert_eq!(judge.verdict(&prefix), Verdict::Duplicitous);
        assert_eq!(judge.del(), std::slice::from_ref(&evidence));
        // The lockout holds after the restart.
        let ixn_c = hab1
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAnchorC_document_hash_CCCCCCCCCCCCC"})],
                hab1_store.as_ref(),
            )
            .unwrap();
        assert!(judge.process(&ixn_c).is_err());
        assert_eq!(judge.del().len(), 1);
    }

    /// Regression (KERI-B006): a fork signed by a key a later rotation
    /// retired was checked against the current key state, failed, and went
    /// unrecorded. It is recorded, but whoever holds a retired key cannot
    /// brand the identifier duplicitous: it stays trusted, keeps accepting
    /// its controller's events, and stays so across a restart.
    #[test]
    fn test_judge_records_a_fork_by_a_retired_key_without_flagging() {
        let (mut hab1, icp_msg, hab1_store) = make_hab("hab1", [0xDE; 16]);
        let (mut hab2, _, hab2_store) = make_hab("hab2", [0xDE; 16]);
        let ixn_a = hab1
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAnchorA_document_hash_AAAAAAAAAAAAA"})],
                hab1_store.as_ref(),
            )
            .unwrap();
        let rot = hab1
            .rotate(
                &crate::config::RotationConfig::default(),
                hab1_store.as_ref(),
            )
            .unwrap();
        // hab2 still holds the inception keys, which the rotation retired.
        let ixn_b = hab2
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAnchorB_document_hash_BBBBBBBBBBBBB"})],
                hab2_store.as_ref(),
            )
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        {
            let mut judge = Judge::new(Box::new(LmdbStore::open(dir.path()).unwrap())).unwrap();
            judge.process(&icp_msg).unwrap();
            judge.process(&ixn_a).unwrap();
            judge.process(&rot).unwrap();
            match judge.process(&ixn_b).unwrap() {
                JudgeResult::RetiredKeyFork(ev) => {
                    assert_eq!(ev.sn, 1);
                    assert!(ev.retired_keys);
                }
                other => panic!("expected RetiredKeyFork, got {other:?}"),
            }
            assert_eq!(judge.verdict(hab1.prefix()), Verdict::Trusted);
            assert_eq!(judge.evidence_for(hab1.prefix()).len(), 1);
            let next = hab1
                .interact(
                    &[affinidi_keri_core::sad!({"d": "EAnchorC_document_hash_CCCCCCCCCCCCC"})],
                    hab1_store.as_ref(),
                )
                .unwrap();
            assert!(matches!(
                judge.process(&next).unwrap(),
                JudgeResult::Accepted(_)
            ));
        }
        let mut judge = Judge::new(Box::new(LmdbStore::open(dir.path()).unwrap())).unwrap();
        assert!(!judge.is_duplicitous(hab1.prefix()));
        assert_eq!(judge.evidence_for(hab1.prefix()).len(), 1);
        let next = hab1
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAnchorD_document_hash_DDDDDDDDDDDDD"})],
                hab1_store.as_ref(),
            )
            .unwrap();
        assert!(matches!(
            judge.process(&next).unwrap(),
            JudgeResult::Accepted(_)
        ));
        assert_eq!(judge.verdict(hab1.prefix()), Verdict::Trusted);
    }

    /// Genuine duplicity after a rotation: two different events at one
    /// sequence number, both signed by the current keys, flag the prefix.
    #[test]
    fn test_judge_flags_a_fork_by_current_keys_after_a_rotation() {
        let (mut hab1, icp_msg, hab1_store) = make_hab("hab1", [0xDE; 16]);
        let (mut hab2, _, hab2_store) = make_hab("hab2", [0xDE; 16]);
        let rotation = crate::config::RotationConfig::default();
        let rot1 = hab1.rotate(&rotation, hab1_store.as_ref()).unwrap();
        let rot2 = hab2.rotate(&rotation, hab2_store.as_ref()).unwrap();
        assert_eq!(rot1, rot2, "the same salt makes the same rotation");
        let ixn_a = hab1
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAnchorA_document_hash_AAAAAAAAAAAAA"})],
                hab1_store.as_ref(),
            )
            .unwrap();
        let ixn_b = hab2
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAnchorB_document_hash_BBBBBBBBBBBBB"})],
                hab2_store.as_ref(),
            )
            .unwrap();

        let mut judge = Judge::new(temp_store()).unwrap();
        judge.process(&icp_msg).unwrap();
        judge.process(&rot1).unwrap();
        judge.process(&ixn_a).unwrap();
        match judge.process(&ixn_b).unwrap() {
            JudgeResult::DuplicityDetected(ev) => {
                assert_eq!(ev.sn, 2);
                assert!(!ev.retired_keys);
            }
            other => panic!("expected DuplicityDetected, got {other:?}"),
        }
        assert_eq!(judge.verdict(hab1.prefix()), Verdict::Duplicitous);
        // The current key state verified it: nothing was replayed.
        assert!(judge.periods.is_empty());
    }

    /// Regression (keri-rs #39): each conflicting event replayed the whole
    /// KEL to verify it. A forged one in the current establishment period is
    /// refused against the current key state; one before it, against key
    /// states rebuilt once per establishment event and then reused.
    #[test]
    fn test_judge_verifies_forged_forks_without_replaying_per_request() {
        let (mut hab, icp_msg, hab_store) = make_hab("hab", [0x5A; 16]);
        let mut judge = Judge::new(temp_store()).unwrap();
        judge.process(&icp_msg).unwrap();
        let mut events = Vec::new();
        for i in 0..20 {
            let ixn = hab
                .interact(
                    &[affinidi_keri_core::sad!({"d": format!("E{i:_<43}")})],
                    hab_store.as_ref(),
                )
                .unwrap();
            judge.process(&ixn).unwrap();
            events.push(ixn);
        }
        let rot = hab
            .rotate(
                &crate::config::RotationConfig::default(),
                hab_store.as_ref(),
            )
            .unwrap();
        judge.process(&rot).unwrap();
        let ixn = hab
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAfter_document_hash________________"})],
                hab_store.as_ref(),
            )
            .unwrap();
        judge.process(&ixn).unwrap();

        // A conflicting body with no signatures, at `sn`.
        let forged = |sn: u64| {
            let mut sad = affinidi_keri_core::serder::Serder::from_raw(&events[0])
                .unwrap()
                .sad()
                .clone();
            sad.insert("v", "KERI10JSON000000_");
            sad.insert("s", format!("{sn:x}"));
            sad.insert("a", affinidi_keri_core::sad::SadValue::Array(vec![]));
            // Size the version string, then compute the SAID over it.
            let json = affinidi_keri_core::version::SerializationKind::Json;
            affinidi_keri_core::said::compute_said(&mut sad, "d", "E", json).unwrap();
            let mut sad = affinidi_keri_core::serder::Serder::new(json, sad)
                .unwrap()
                .take_sad();
            affinidi_keri_core::said::compute_said(&mut sad, "d", "E", json).unwrap();
            affinidi_keri_core::serder::Serder::new(json, sad)
                .unwrap()
                .raw()
                .to_vec()
        };

        // In the current period (after the rotation at sn 21).
        assert!(judge.process(&forged(22)).is_err());
        assert!(judge.periods.is_empty(), "replayed for the current period");

        // Before the rotation: built once, then reused.
        assert!(judge.process(&forged(5)).is_err());
        let built = judge.periods[hab.prefix()].1.as_ptr();
        assert_eq!(judge.periods[hab.prefix()].1.len(), 1);
        for sn in [1, 7, 20] {
            assert!(judge.process(&forged(sn)).is_err());
        }
        assert_eq!(judge.periods[hab.prefix()].1.as_ptr(), built, "rebuilt");
        assert!(!judge.is_duplicitous(hab.prefix()));
        assert!(judge.del().is_empty());
    }

    /// A conflicting event that does not verify against the key state at its
    /// sequence number is an error, not duplicity.
    #[test]
    fn test_judge_refuses_an_unsigned_conflicting_event() {
        let (mut hab1, icp_msg, hab1_store) = make_hab("hab1", [0xDE; 16]);
        let (mut hab2, _, hab2_store) = make_hab("hab2", [0xDE; 16]);
        let ixn_a = hab1
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAnchorA_document_hash_AAAAAAAAAAAAA"})],
                hab1_store.as_ref(),
            )
            .unwrap();
        let ixn_b = hab2
            .interact(
                &[affinidi_keri_core::sad!({"d": "EAnchorB_document_hash_BBBBBBBBBBBBB"})],
                hab2_store.as_ref(),
            )
            .unwrap();
        let unsigned_b = affinidi_keri_core::serder::Serder::from_raw(&ixn_b)
            .unwrap()
            .raw()
            .to_vec();

        let mut judge = Judge::new(temp_store()).unwrap();
        judge.process(&icp_msg).unwrap();
        judge.process(&ixn_a).unwrap();
        assert!(judge.process(&unsigned_b).is_err());
        assert_eq!(judge.verdict(hab1.prefix()), Verdict::Trusted);
        assert!(judge.del().is_empty());
    }

    /// A rotation that supersedes interaction events (KERI recovery) is
    /// accepted, not duplicity; replaying a superseded event is not a
    /// conflict; a new fork by the retired key is.
    #[test]
    fn test_judge_accepts_a_recovery_rotation() {
        let kel = crate::direct::recovery_fixture::build();
        let dir = tempfile::tempdir().unwrap();
        {
            let mut judge = Judge::new(Box::new(LmdbStore::open(dir.path()).unwrap())).unwrap();
            for e in [&kel.icp, &kel.ixn1, &kel.ixn2, &kel.ixn3] {
                assert!(matches!(
                    judge.process(&e.composed).unwrap(),
                    JudgeResult::Accepted(_)
                ));
            }
            assert!(matches!(
                judge.process(&kel.rot2.composed).unwrap(),
                JudgeResult::Accepted(_)
            ));
            assert_eq!(judge.kevers()[&kel.prefix].state().said, kel.rot2.said);
            assert!(matches!(
                judge.process(&kel.ixn2.composed).unwrap(),
                JudgeResult::DuplicateAccepted
            ));
            assert!(!judge.is_duplicitous(&kel.prefix));
        }

        // After a restart the KEL rebuilds to the rotation and continues.
        let mut judge = Judge::new(Box::new(LmdbStore::open(dir.path()).unwrap())).unwrap();
        assert!(matches!(
            judge.process(&kel.ixn3_after.composed).unwrap(),
            JudgeResult::Accepted(_)
        ));
        assert_eq!(judge.verdict(&kel.prefix), Verdict::Trusted);

        // A fork at sn 1 signed by R0, which the recovery retired: recorded,
        // but the recovered identifier is not branded duplicitous.
        match judge.process(&kel.ixn1_fork.composed).unwrap() {
            JudgeResult::RetiredKeyFork(ev) => {
                assert_eq!(ev.sn, 1);
                assert!(ev.retired_keys);
            }
            other => panic!("expected RetiredKeyFork, got {other:?}"),
        }
        assert_eq!(judge.verdict(&kel.prefix), Verdict::Trusted);
        assert_eq!(judge.evidence_for(&kel.prefix).len(), 1);
    }
}
