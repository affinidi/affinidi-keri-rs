//! Direct mode protocol.
//!
//! Direct mode is the simplest KERI communication pattern: one identifier
//! sends events directly to another, which verifies signatures and updates
//! its view of the sender's key state.

use std::collections::HashMap;

use affinidi_keri_core::CoreError;
use affinidi_keri_core::kever::Kever;
use affinidi_keri_core::parser::{self, Attachment, ParsedMessage};
use affinidi_keri_core::serder::Serder;
use affinidi_keri_crypto::{Siger, Verfer};
use affinidi_keri_db::KeriStore;

use crate::error::KeriError;

/// The result of processing an incoming message in direct mode.
#[derive(Debug)]
pub struct ProcessResult {
    /// The identifier prefix of the event.
    pub prefix: String,
    /// The sequence number of the event.
    pub sn: u64,
    /// The SAID of the event.
    pub said: String,
    /// The event type (ilk) tag.
    pub ilk: String,
}

/// Extract controller signatures from parsed attachments.
pub(crate) fn extract_controller_sigs(attachments: &[Attachment]) -> Vec<Siger> {
    let mut sigs = Vec::new();
    for att in attachments {
        if let Attachment::ControllerSigs(s) = att {
            sigs.extend_from_slice(s);
        }
    }
    sigs
}

/// Extract verification keys from a serialized event's `"k"` field.
pub(crate) fn verfers_from_serder(serder: &Serder) -> Result<Vec<Verfer>, KeriError> {
    let keys: Vec<String> = serder
        .sad()
        .get("k")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    keys.iter()
        .map(|k| Verfer::from_qb64(k).map_err(KeriError::Crypto))
        .collect::<Result<Vec<_>, _>>()
}

/// Parse the controller signatures `process_parsed` stores for an event: the
/// concatenated qb64 of each indexed signature.
fn sigs_from_stored(bytes: &[u8]) -> Result<Vec<Siger>, KeriError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| CoreError::ParseError("stored signatures are not ASCII".into()))?;
    let mut sigs = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let first = rest.chars().next().unwrap_or_default();
        let hs = affinidi_cesr::tables::indexer_hardage(first).ok_or_else(|| {
            CoreError::ParseError(format!("stored signature has unknown code '{first}'"))
        })?;
        let code = rest
            .get(..hs)
            .ok_or_else(|| CoreError::ParseError("stored signature is truncated".into()))?;
        let fs = affinidi_cesr::tables::indexer_sizage(code)
            .map(|s| s.fs)
            .filter(|fs| *fs > 0)
            .ok_or_else(|| {
                CoreError::ParseError(format!("stored signature has unknown code '{code}'"))
            })?;
        let qb64 = rest
            .get(..fs)
            .ok_or_else(|| CoreError::ParseError("stored signature is truncated".into()))?;
        sigs.push(Siger::from_qb64(qb64)?);
        rest = &rest[fs..];
    }
    Ok(sigs)
}

/// Rebuild the key state of `prefix` from the KEL held in `store`,
/// re-verifying every event's SAID and controller signatures in order.
///
/// Returns `None` when the store holds no KEL for `prefix`. Any event that is
/// missing, out of order or fails verification is an error: a key state that
/// cannot be re-derived is never trusted. Witness receipts are not stored with
/// the event, so they are not re-checked here; they were checked when the
/// event was first accepted.
///
/// A store written before [`KeriStore::store_event`] dropped superseded
/// entries can still hold, above a superseding rotation, interaction events
/// the rotation replaced. Such an event chains (`p`) to the event the KEL
/// replaced at the sequence number before it, not to the KEL's own; it, and
/// every entry after it, is not part of the log (KERI recovery: a rotation
/// takes the interaction events it supersedes with it), so the rebuild stops
/// there. An entry that chains to neither is an error.
///
/// # Errors
/// Returns `KeriError` if the stored KEL cannot be read or does not verify.
pub fn load_kever(prefix: &str, store: &dyn KeriStore) -> Result<Option<Kever>, KeriError> {
    replay_kel(prefix, store, |_| {})
}

/// The key states of `prefix` that later establishment events closed, in
/// order: for each establishment event after inception, the key state just
/// before it, rebuilt and re-verified as [`load_kever`] does. Each covers,
/// through [`Kever::at`], the sequence numbers from its own establishment
/// event up to the event before the next one.
pub(crate) fn establishment_periods(
    prefix: &str,
    store: &dyn KeriStore,
) -> Result<Vec<Kever>, KeriError> {
    let mut periods = Vec::new();
    replay_kel(prefix, store, |before| periods.push(before.clone()))?;
    Ok(periods)
}

/// Whether `serder`, the KEL's entry after `tip`, is an interaction event a
/// superseding rotation replaced: it chains to a stored event of `prefix` at
/// the previous sequence number that is not the KEL's.
fn is_superseded(
    serder: &Serder,
    tip: &Kever,
    prefix: &str,
    sn: u64,
    store: &dyn KeriStore,
) -> Result<bool, KeriError> {
    let prior = serder
        .sad()
        .get("p")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if prior.is_empty() || prior == tip.state().last_event_digest {
        return Ok(false);
    }
    let not_superseded = || {
        KeriError::Core(CoreError::Validation(format!(
            "stored event at sn {sn} for {prefix} chains to {prior}, which is neither the KEL's \
             event before it nor one a rotation superseded"
        )))
    };
    if serder.ilk()? != "ixn" {
        return Err(not_superseded());
    }
    let replaced = store
        .get_event(prior)?
        .ok_or_else(not_superseded)
        .and_then(|raw| Ok(Serder::from_raw(&raw)?))?;
    if replaced.said()? != prior
        || replaced.verify_said("E").is_err()
        || replaced.prefix()? != prefix
        || Some(replaced.sn()?) != sn.checked_sub(1)
    {
        return Err(not_superseded());
    }
    Ok(true)
}

/// Replay the stored KEL of `prefix`, handing `before_establishment` the key
/// state just before each establishment event after inception.
fn replay_kel(
    prefix: &str,
    store: &dyn KeriStore,
    mut before_establishment: impl FnMut(&Kever),
) -> Result<Option<Kever>, KeriError> {
    let kel = store.get_kel(prefix)?;
    let mut kever: Option<Kever> = None;
    for (expected_sn, (sn, said)) in (0u64..).zip(kel) {
        if sn != expected_sn {
            return Err(KeriError::Core(CoreError::OutOfOrder {
                expected: expected_sn,
                got: sn,
            }));
        }
        let raw = store
            .get_event(&said)?
            .ok_or_else(|| KeriError::NotFound(format!("stored event {said} for {prefix}")))?;
        let sigs = match store.get_signatures(&said)? {
            Some(bytes) => sigs_from_stored(&bytes)?,
            None => Vec::new(),
        };
        let serder = Serder::from_raw(&raw)?;
        if serder.said()? != said || serder.prefix()? != prefix || serder.sn()? != sn {
            return Err(KeriError::Core(CoreError::Validation(format!(
                "stored event {said} does not match its KEL entry for {prefix} at sn {sn}"
            ))));
        }
        match kever.as_mut() {
            None => {
                let verfers = verfers_from_serder(&serder)?;
                kever = Some(Kever::new(&serder, &sigs, &verfers)?);
            }
            Some(k) => {
                if is_superseded(&serder, k, prefix, sn, store)? {
                    break;
                }
                if serder.ilk()? != "ixn" {
                    before_establishment(k);
                }
                k.update(&serder, &sigs)?;
            }
        }
    }
    Ok(kever)
}

/// Make sure `kevers` holds the key state of `prefix` if `store` has a KEL
/// for it, rebuilding it with [`load_kever`] on first touch (for example after
/// a restart, when `kevers` starts empty).
///
/// Returns whether `kevers` now holds `prefix`.
pub(crate) fn ensure_kever(
    prefix: &str,
    store: &dyn KeriStore,
    kevers: &mut HashMap<String, Kever>,
) -> Result<bool, KeriError> {
    if kevers.contains_key(prefix) {
        return Ok(true);
    }
    match load_kever(prefix, store)? {
        Some(kever) => {
            kevers.insert(prefix.to_string(), kever);
            Ok(true)
        }
        None => Ok(false),
    }
}

/// A non-transferable receipt couple: (receipter prefix qb64, raw signature).
type ReceiptCouple = (String, Vec<u8>);

/// Verify the non-transferable receipt couples of an `rct` message against
/// the receipted event: the one this store holds in the KEL of `i` at `s`.
///
/// `d` names the receipted event (keripy), or is the receipt's own SAID (this
/// crate's [`Hab::receipt_message`](crate::hab::Hab::receipt_message)); any
/// other `d` is refused. Every couple must verify; an `rct` with none is an
/// error. Returns the receipted event's SAID and the de-duplicated couples.
fn verify_receipt_couples(
    store: &dyn KeriStore,
    rct: &Serder,
    couples: &[ReceiptCouple],
) -> Result<(String, Vec<ReceiptCouple>), KeriError> {
    let prefix = rct.prefix()?;
    let sn = rct.sn()?;
    let d = rct.said()?;
    if couples.is_empty() {
        return Err(KeriError::Core(CoreError::Validation(
            "receipt carries no non-transferable receipt couples".into(),
        )));
    }
    let receipted = store.get_kel_said(&prefix, sn)?.ok_or_else(|| {
        KeriError::NotFound(format!(
            "no event in the KEL of {prefix} at sn {sn} to receipt"
        ))
    })?;
    if d != receipted {
        affinidi_keri_core::said::verify_said(rct.sad(), "d", "E", rct.kind()).map_err(|_| {
            KeriError::Core(CoreError::Validation(format!(
                "receipt names event {d}, but the KEL of {prefix} holds {receipted} at sn {sn}"
            )))
        })?;
    }
    let raw = store
        .get_event(&receipted)?
        .ok_or_else(|| KeriError::NotFound(format!("receipted event {receipted}")))?;
    let mut verified: Vec<ReceiptCouple> = Vec::new();
    for (pfx, sig) in couples {
        let verfer = Verfer::from_qb64(pfx)?;
        // Only a non-transferable prefix is its own key; a transferable one
        // cannot sign a receipt couple.
        if verfer.transferable() || !verfer.verify(&raw, sig)? {
            return Err(KeriError::Core(CoreError::Validation(format!(
                "receipt couple from {pfx} does not verify against event {receipted}"
            ))));
        }
        if !verified.iter().any(|(p, _)| p == pfx) {
            verified.push((pfx.clone(), sig.clone()));
        }
    }
    Ok((receipted, verified))
}

/// Process an incoming message stream in direct mode.
///
/// Parses raw bytes and delegates to [`process_parsed`].
pub fn process_message(
    data: &[u8],
    store: &dyn KeriStore,
    kevers: &mut HashMap<String, Kever>,
) -> Result<ProcessResult, KeriError> {
    let (parsed, _consumed) = parser::parse_next(data)?;
    process_parsed(parsed, store, kevers)
}

/// Process a pre-parsed message in direct mode.
///
/// Takes `ParsedMessage` by value so it can consume the SAD without cloning.
///
/// 1. Rebuilds the sender's key state from `store` if `kevers` lacks it.
/// 2. Verifies controller signatures via `Kever`.
/// 3. Verifies witness receipt couples when a backer threshold is set.
/// 4. Stores the event, KEL entry, signatures, and receipts.
/// 5. Tracks verified key state in the `kevers` map.
///
/// Fails closed: a `rot`, `ixn` or `drt` for a prefix with no known key state
/// is an error (out-of-order events are not escrowed), an `rct` is stored only
/// if every receipt couple verifies against the receipted event in the KEL,
/// and any other message type is refused. `Ok` always means "verified and
/// stored".
///
/// Returns a `ProcessResult` describing the processed event.
pub fn process_parsed(
    mut parsed: ParsedMessage,
    store: &dyn KeriStore,
    kevers: &mut HashMap<String, Kever>,
) -> Result<ProcessResult, KeriError> {
    let prefix = parsed.serder.prefix()?;
    let sn = parsed.serder.sn()?;
    let said = parsed.serder.said()?;
    let ilk = parsed.serder.ilk()?;

    // Separate attachment types
    let controller_sigs = extract_controller_sigs(&parsed.attachments);
    let mut receipt_couples = Vec::new();
    let mut raw_sig_bytes = Vec::new();

    for att in &parsed.attachments {
        match att {
            Attachment::ControllerSigs(sigs) => {
                for sig in sigs {
                    let qb64 = sig.qb64().map_err(KeriError::Crypto)?;
                    raw_sig_bytes.extend_from_slice(qb64.as_bytes());
                }
            }
            Attachment::ReceiptCouples(couples) => {
                receipt_couples.extend_from_slice(couples);
            }
            Attachment::WitnessSigs(_)
            | Attachment::FirstSeenReplayCouples(_)
            | Attachment::SealSourceCouples(_) => {}
            // `Attachment` is non-exhaustive; a group added later is ignored
            // here only because it is not one this path verifies against.
            _ => {}
        }
    }

    match ilk.as_str() {
        "icp" | "dip" => {
            // Reject duplicate inceptions: a KEL can only have one inception
            // per prefix. Check the store too, so a restart (empty `kevers`)
            // cannot let a second inception overwrite the stored one.
            if ensure_kever(&prefix, store, kevers)? {
                return Err(KeriError::AlreadyExists(format!(
                    "inception already exists for prefix '{prefix}'"
                )));
            }

            // Extract verfers before consuming the SAD
            let verfers = verfers_from_serder(&parsed.serder)?;

            // Take ownership of the SAD to avoid cloning during deserialization
            let sad = parsed.serder.take_sad();
            let kever =
                Kever::new_from_parts(parsed.serder.raw(), sad, &controller_sigs, &verfers)?;

            // Verify witness receipts if backer threshold > 0
            if kever.state().backer_threshold > 0 {
                kever.verify_witness_receipts(parsed.serder.raw(), &receipt_couples)?;
            }

            // Store event, KEL, first-seen, signatures in one transaction
            let sigs = if raw_sig_bytes.is_empty() {
                None
            } else {
                Some(raw_sig_bytes.as_slice())
            };
            store.store_event(&said, parsed.serder.raw(), &prefix, sn, sigs)?;

            kevers.insert(prefix.clone(), kever);
        }
        "rot" | "ixn" | "drt" => {
            // Never report an event as processed without verifying it: with
            // no key state (none in memory and no KEL in the store) there is
            // nothing to verify it against.
            ensure_kever(&prefix, store, kevers)?;
            let Some(kever) = kevers.get_mut(&prefix) else {
                return Err(KeriError::NotFound(format!(
                    "no key state for prefix '{prefix}': cannot verify {ilk} at sn {sn} \
                     (out-of-order events are not escrowed)"
                )));
            };
            {
                // Take ownership of the SAD and verify without cloning
                let sad = parsed.serder.take_sad();
                let new_state =
                    kever.verify_update_owned(parsed.serder.raw(), sad, &controller_sigs)?;

                // Verify witness receipts against the proposed state
                if new_state.backer_threshold > 0 {
                    Kever::verify_witness_receipts_static(
                        parsed.serder.raw(),
                        &receipt_couples,
                        &new_state.backers,
                        new_state.backer_threshold,
                    )?;
                }

                // Persist to storage BEFORE updating in-memory state.
                // If the DB write fails, the Kever remains at its prior state.
                let sigs = if raw_sig_bytes.is_empty() {
                    None
                } else {
                    Some(raw_sig_bytes.as_slice())
                };
                store.store_event(&said, parsed.serder.raw(), &prefix, sn, sigs)?;

                // Storage succeeded — now commit the in-memory update
                kever.apply_verified_update(new_state);
            }
        }
        "rct" => {
            // Receipt message: `i` and `s` name the receipted event. Every
            // couple must be a valid signature over that event, as this
            // store holds it in the KEL, before anything is stored; the
            // receipts are stored under the receipted event's SAID.
            let (receipted, verified) =
                verify_receipt_couples(store, &parsed.serder, &receipt_couples)?;
            let mut rct_bytes = Vec::new();
            for (pfx, sig) in &verified {
                rct_bytes.extend_from_slice(pfx.as_bytes());
                rct_bytes.extend_from_slice(sig);
            }
            store.put_receipts(&receipted, &rct_bytes)?;
        }
        _ => {
            // A message type this path does not verify is refused, never
            // stored: storing it unverified would let anyone write under any
            // SAID.
            return Err(KeriError::Core(CoreError::UnexpectedIlk(format!(
                "direct mode does not process '{ilk}' messages"
            ))));
        }
    }

    Ok(ProcessResult {
        prefix,
        sn,
        said,
        ilk,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{InceptionConfig, RotationConfig};
    use crate::hab::Hab;
    use affinidi_keri_db::lmdb::LmdbStore;

    fn temp_store() -> LmdbStore {
        let dir = tempfile::tempdir().unwrap();
        LmdbStore::open(dir.path()).unwrap()
    }

    #[test]
    fn test_direct_mode_process_inception() {
        let creator_store = temp_store();
        let config = InceptionConfig::builder().salt(vec![0x01u8; 16]).build();
        let (hab, msg) = Hab::incept("alice", &config, &creator_store).unwrap();

        // Receiver processes the message
        let receiver_store = temp_store();
        let mut kevers = HashMap::new();

        let result = process_message(&msg, &receiver_store, &mut kevers).unwrap();
        assert_eq!(result.prefix, hab.prefix());
        assert_eq!(result.sn, 0);
        assert_eq!(result.ilk, "icp");

        // Verify kever was created
        assert!(kevers.contains_key(hab.prefix()));
        assert_eq!(kevers[hab.prefix()].sn(), 0);

        // Verify event was stored
        let stored = receiver_store.get_event(&result.said).unwrap();
        assert!(stored.is_some());

        // Verify KEL was stored
        let kel = receiver_store.get_kel(hab.prefix()).unwrap();
        assert_eq!(kel.len(), 1);
    }

    #[test]
    fn test_direct_mode_process_rotation() {
        let creator_store = temp_store();
        let config = InceptionConfig::builder().salt(vec![0x01u8; 16]).build();
        let (mut hab, icp_msg) = Hab::incept("alice", &config, &creator_store).unwrap();

        let rot_config = RotationConfig::default();
        let rot_msg = hab.rotate(&rot_config, &creator_store).unwrap();

        // Receiver processes both messages
        let receiver_store = temp_store();
        let mut kevers = HashMap::new();

        process_message(&icp_msg, &receiver_store, &mut kevers).unwrap();
        let result = process_message(&rot_msg, &receiver_store, &mut kevers).unwrap();

        assert_eq!(result.sn, 1);
        assert_eq!(result.ilk, "rot");
        assert_eq!(kevers[hab.prefix()].sn(), 1);

        // Verify KEL has two entries
        let kel = receiver_store.get_kel(hab.prefix()).unwrap();
        assert_eq!(kel.len(), 2);
    }

    #[test]
    fn test_direct_mode_end_to_end_roundtrip() {
        let creator_store = temp_store();
        let config = InceptionConfig::builder().salt(vec![0x42u8; 16]).build();
        let (mut hab, icp_msg) = Hab::incept("alice", &config, &creator_store).unwrap();

        // Rotate
        let rot_config = RotationConfig::default();
        let rot_msg = hab.rotate(&rot_config, &creator_store).unwrap();

        // Interact with anchor
        let anchor = affinidi_keri_core::sad!({"d": "ETestDigest_____________________________"});
        let ixn_msg = hab.interact(&[anchor], &creator_store).unwrap();

        // Receiver processes all three events
        let receiver_store = temp_store();
        let mut kevers = HashMap::new();

        let r1 = process_message(&icp_msg, &receiver_store, &mut kevers).unwrap();
        assert_eq!(r1.ilk, "icp");
        assert_eq!(r1.sn, 0);

        let r2 = process_message(&rot_msg, &receiver_store, &mut kevers).unwrap();
        assert_eq!(r2.ilk, "rot");
        assert_eq!(r2.sn, 1);

        let r3 = process_message(&ixn_msg, &receiver_store, &mut kevers).unwrap();
        assert_eq!(r3.ilk, "ixn");
        assert_eq!(r3.sn, 2);

        // Verify final state
        let kever = &kevers[hab.prefix()];
        assert_eq!(kever.sn(), 2);

        // Verify full KEL in receiver's store
        let kel = receiver_store.get_kel(hab.prefix()).unwrap();
        assert_eq!(kel.len(), 3);
        assert_eq!(kel[0].0, 0);
        assert_eq!(kel[1].0, 1);
        assert_eq!(kel[2].0, 2);

        // Verify each event can be retrieved from the store
        for (_, said) in &kel {
            let event_bytes = receiver_store.get_event(said).unwrap();
            assert!(event_bytes.is_some());
        }
    }

    #[test]
    fn test_direct_mode_multiple_identifiers() {
        let store_a = temp_store();
        let store_b = temp_store();
        let config = InceptionConfig::default();

        let (hab_a, msg_a) = Hab::incept("alice", &config, &store_a).unwrap();
        let (hab_b, msg_b) = Hab::incept("bob", &config, &store_b).unwrap();

        // Verifier processes both inception events
        let verifier_store = temp_store();
        let mut kevers = HashMap::new();

        process_message(&msg_a, &verifier_store, &mut kevers).unwrap();
        process_message(&msg_b, &verifier_store, &mut kevers).unwrap();

        assert_eq!(kevers.len(), 2);
        assert!(kevers.contains_key(hab_a.prefix()));
        assert!(kevers.contains_key(hab_b.prefix()));
    }

    #[test]
    fn test_direct_mode_inception_with_witnesses() {
        // Create two non-transferable witnesses
        let w1_store = temp_store();
        let w2_store = temp_store();
        let w1_config = InceptionConfig::builder()
            .transferable(false)
            .salt(vec![0x10u8; 16])
            .build();
        let w2_config = InceptionConfig::builder()
            .transferable(false)
            .salt(vec![0x20u8; 16])
            .build();
        let (w1, _) = Hab::incept("wit1", &w1_config, &w1_store).unwrap();
        let (w2, _) = Hab::incept("wit2", &w2_config, &w2_store).unwrap();

        // Use the witness verfer qb64 as backer prefixes (non-transferable
        // witness prefix IS the public key)
        let w1_verfer = w1.signers()[0].verfer().qb64().unwrap();
        let w2_verfer = w2.signers()[0].verfer().qb64().unwrap();

        // Create controller with backer_threshold=2
        let ctrl_store = temp_store();
        let ctrl_config = InceptionConfig::builder()
            .salt(vec![0x30u8; 16])
            .backer_threshold(2)
            .backers(vec![w1_verfer, w2_verfer])
            .build();
        let (ctrl, ctrl_msg) = Hab::incept("ctrl", &ctrl_config, &ctrl_store).unwrap();

        // Parse the event to get the serder
        let ctrl_serder = affinidi_keri_core::serder::Serder::from_raw(&ctrl_msg[..]).unwrap();

        // Witnesses receipt the inception
        let witness_attachment =
            Hab::compose_witness_receipt_attachment(&ctrl_serder, &[&w1, &w2]).unwrap();

        // Compose full message: event + controller sigs + witness receipts
        let mut full_msg = ctrl_msg.clone();
        full_msg.extend_from_slice(&witness_attachment);

        // Verifier processes
        let verifier_store = temp_store();
        let mut kevers = HashMap::new();
        let result = process_message(&full_msg, &verifier_store, &mut kevers).unwrap();

        assert_eq!(result.ilk, "icp");
        assert_eq!(result.prefix, ctrl.prefix());
        assert!(kevers.contains_key(ctrl.prefix()));
        assert_eq!(kevers[ctrl.prefix()].state().backer_threshold, 2);
    }

    #[test]
    fn test_direct_mode_inception_insufficient_witnesses_fails() {
        // Create two non-transferable witnesses
        let w1_store = temp_store();
        let w1_config = InceptionConfig::builder()
            .transferable(false)
            .salt(vec![0x10u8; 16])
            .build();
        let (w1, _) = Hab::incept("wit1", &w1_config, &w1_store).unwrap();

        let w2_store = temp_store();
        let w2_config = InceptionConfig::builder()
            .transferable(false)
            .salt(vec![0x20u8; 16])
            .build();
        let (w2, _) = Hab::incept("wit2", &w2_config, &w2_store).unwrap();

        let w1_verfer = w1.signers()[0].verfer().qb64().unwrap();
        let w2_verfer = w2.signers()[0].verfer().qb64().unwrap();

        // Controller requires 2 witnesses
        let ctrl_store = temp_store();
        let ctrl_config = InceptionConfig::builder()
            .salt(vec![0x30u8; 16])
            .backer_threshold(2)
            .backers(vec![w1_verfer, w2_verfer])
            .build();
        let (_ctrl, ctrl_msg) = Hab::incept("ctrl", &ctrl_config, &ctrl_store).unwrap();

        // Only have 1 witness receipt
        let ctrl_serder = affinidi_keri_core::serder::Serder::from_raw(&ctrl_msg[..]).unwrap();
        let witness_attachment =
            Hab::compose_witness_receipt_attachment(&ctrl_serder, &[&w1]).unwrap();

        let mut full_msg = ctrl_msg.clone();
        full_msg.extend_from_slice(&witness_attachment);

        // Should fail — need 2 witnesses, only have 1
        let verifier_store = temp_store();
        let mut kevers = HashMap::new();
        let result = process_message(&full_msg, &verifier_store, &mut kevers);
        assert!(result.is_err());
    }

    #[test]
    fn test_direct_mode_rct_message_processing() {
        // Create controller
        let ctrl_store = temp_store();
        let ctrl_config = InceptionConfig::builder().salt(vec![0x01u8; 16]).build();
        let (ctrl, ctrl_msg) = Hab::incept("ctrl", &ctrl_config, &ctrl_store).unwrap();

        // Process inception first
        let verifier_store = temp_store();
        let mut kevers = HashMap::new();
        process_message(&ctrl_msg, &verifier_store, &mut kevers).unwrap();

        // Create a witness and have it send a receipt message
        let w_store = temp_store();
        let w_config = InceptionConfig::builder()
            .transferable(false)
            .salt(vec![0x50u8; 16])
            .build();
        let (witness, _) = Hab::incept("witness", &w_config, &w_store).unwrap();

        let ctrl_serder = affinidi_keri_core::serder::Serder::from_raw(&ctrl_msg[..]).unwrap();
        let rct_msg = witness.receipt_message(&ctrl_serder, &w_store).unwrap();

        // Process the receipt message
        let result = process_message(&rct_msg, &verifier_store, &mut kevers).unwrap();
        assert_eq!(result.ilk, "rct");

        // Controller kever should still be there and unchanged
        assert!(kevers.contains_key(ctrl.prefix()));
        assert_eq!(kevers[ctrl.prefix()].sn(), 0);
    }

    #[test]
    fn test_direct_mode_duplicate_inception_rejected() {
        let store_a = temp_store();
        let config = InceptionConfig::builder().salt(vec![0x01u8; 16]).build();
        let (_hab, msg) = Hab::incept("alice", &config, &store_a).unwrap();

        let receiver_store = temp_store();
        let mut kevers = HashMap::new();

        // First inception succeeds
        process_message(&msg, &receiver_store, &mut kevers).unwrap();

        // Replaying the same inception must be rejected
        let result = process_message(&msg, &receiver_store, &mut kevers);
        assert!(result.is_err(), "duplicate inception must be rejected");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("inception already exists"),
            "unexpected error: {err}"
        );
    }

    /// The event body alone, without its signatures: what a forger without
    /// the controller's keys can send.
    fn unsigned(msg: &[u8]) -> Vec<u8> {
        Serder::from_raw(msg).unwrap().raw().to_vec()
    }

    /// Regression (RL-02): a rot/ixn for a prefix with no known key state was
    /// returned as `Ok` without any signature check.
    #[test]
    fn test_direct_mode_update_without_key_state_is_refused() {
        let creator_store = temp_store();
        let config = InceptionConfig::builder().salt(vec![0x01u8; 16]).build();
        let (mut hab, _icp) = Hab::incept("alice", &config, &creator_store).unwrap();
        let anchor = affinidi_keri_core::sad!({"d": "ETestDigest_____________________________"});
        let ixn_msg = hab.interact(&[anchor], &creator_store).unwrap();
        let rot_msg = hab
            .rotate(&RotationConfig::default(), &creator_store)
            .unwrap();

        let receiver_store = temp_store();
        let mut kevers = HashMap::new();
        for msg in [&ixn_msg, &rot_msg] {
            let err = process_message(msg, &receiver_store, &mut kevers).unwrap_err();
            assert!(matches!(err, KeriError::NotFound(_)), "got {err:?}");
            let err = process_message(&unsigned(msg), &receiver_store, &mut kevers).unwrap_err();
            assert!(matches!(err, KeriError::NotFound(_)), "got {err:?}");
        }
        assert!(receiver_store.get_kel(hab.prefix()).unwrap().is_empty());
    }

    /// After a restart (`kevers` empty, store kept) key state is rebuilt from
    /// the stored KEL: genuine events verify and forged ones are refused.
    #[test]
    fn test_direct_mode_rebuilds_key_state_after_restart() {
        let creator_store = temp_store();
        let config = InceptionConfig::builder().salt(vec![0x01u8; 16]).build();
        let (mut hab, icp_msg) = Hab::incept("alice", &config, &creator_store).unwrap();
        let rot_msg = hab
            .rotate(&RotationConfig::default(), &creator_store)
            .unwrap();
        let anchor = affinidi_keri_core::sad!({"d": "ETestDigest_____________________________"});
        let ixn_msg = hab.interact(&[anchor], &creator_store).unwrap();

        let receiver_store = temp_store();
        let mut kevers = HashMap::new();
        process_message(&icp_msg, &receiver_store, &mut kevers).unwrap();
        process_message(&rot_msg, &receiver_store, &mut kevers).unwrap();

        // Restart: a fresh key-state map over the same store.
        let mut kevers = HashMap::new();

        // An unsigned ixn is refused, and nothing is stored.
        assert!(process_message(&unsigned(&ixn_msg), &receiver_store, &mut kevers).is_err());
        assert_eq!(receiver_store.get_kel(hab.prefix()).unwrap().len(), 2);
        // The rebuilt key state is the post-rotation one.
        assert_eq!(kevers[hab.prefix()].sn(), 1);

        // A replayed inception cannot overwrite the stored KEL.
        let err = process_message(&icp_msg, &receiver_store, &mut kevers).unwrap_err();
        assert!(matches!(err, KeriError::AlreadyExists(_)), "got {err:?}");

        // The genuine ixn verifies against the rebuilt key state.
        let r = process_message(&ixn_msg, &receiver_store, &mut kevers).unwrap();
        assert_eq!(r.sn, 2);
        assert_eq!(kevers[hab.prefix()].sn(), 2);

        // load_kever re-derives the same state from the store.
        let rebuilt = load_kever(hab.prefix(), &receiver_store).unwrap().unwrap();
        assert_eq!(rebuilt.sn(), 2);
        assert!(
            load_kever("ENoSuchPrefix", &receiver_store)
                .unwrap()
                .is_none()
        );
    }

    /// Regression (KERI-01): an unsigned message with an unknown ilk and the
    /// SAID of a stored event overwrote that event.
    #[test]
    fn test_direct_mode_unknown_ilk_is_refused_and_not_stored() {
        let creator_store = temp_store();
        let config = InceptionConfig::builder().salt(vec![0x01u8; 16]).build();
        let (mut hab, icp_msg) = Hab::incept("alice", &config, &creator_store).unwrap();
        let anchor = affinidi_keri_core::sad!({"d": "ETestDigest_____________________________"});
        let ixn_msg = hab.interact(&[anchor], &creator_store).unwrap();

        let receiver_store = temp_store();
        let mut kevers = HashMap::new();
        process_message(&icp_msg, &receiver_store, &mut kevers).unwrap();
        let r = process_message(&ixn_msg, &receiver_store, &mut kevers).unwrap();
        let before = receiver_store.get_event(&r.said).unwrap().unwrap();

        let forged = affinidi_keri_core::sad!({
            "v": "KERI10JSON000000_",
            "t": "xyz",
            "d": r.said.clone(),
            "i": hab.prefix(),
            "s": "1",
            "a": [{"d": "EForgedAnchor__________________________"}]
        });
        let forged = Serder::new(affinidi_keri_core::version::SerializationKind::Json, forged)
            .unwrap()
            .raw()
            .to_vec();
        let err = process_message(&forged, &receiver_store, &mut kevers).unwrap_err();
        assert!(
            matches!(err, KeriError::Core(CoreError::UnexpectedIlk(_))),
            "got {err:?}"
        );
        assert_eq!(receiver_store.get_event(&r.said).unwrap().unwrap(), before);
    }

    /// Regression (KERI-D02): receipt couples were stored without checking
    /// their signatures.
    #[test]
    fn test_direct_mode_forged_receipt_is_refused() {
        let ctrl_store = temp_store();
        let ctrl_config = InceptionConfig::builder().salt(vec![0x01u8; 16]).build();
        let (ctrl, ctrl_msg) = Hab::incept("ctrl", &ctrl_config, &ctrl_store).unwrap();
        let ctrl_serder = Serder::from_raw(&ctrl_msg[..]).unwrap();
        let ctrl_said = ctrl_serder.said().unwrap();

        let w_store = temp_store();
        let w_config = InceptionConfig::builder()
            .transferable(false)
            .salt(vec![0x50u8; 16])
            .build();
        let (witness, _) = Hab::incept("witness", &w_config, &w_store).unwrap();
        let rct_msg = witness.receipt_message(&ctrl_serder, &w_store).unwrap();

        let verifier_store = temp_store();
        let mut kevers = HashMap::new();

        // A receipt for an event the verifier does not hold is refused.
        assert!(process_message(&rct_msg, &verifier_store, &mut kevers).is_err());

        process_message(&ctrl_msg, &verifier_store, &mut kevers).unwrap();

        // Flip one signature character: the couple no longer verifies.
        let (parsed, _) = parser::parse_next(&rct_msg).unwrap();
        let body_len = parsed.serder.size();
        let mut forged = rct_msg.clone();
        let last = forged.len() - 2;
        forged[last] = if forged[last] == b'A' { b'B' } else { b'A' };
        assert!(forged.len() > body_len);
        assert!(process_message(&forged, &verifier_store, &mut kevers).is_err());
        assert!(verifier_store.get_receipts(&ctrl_said).unwrap().is_none());

        // The genuine receipt is stored under the receipted event's SAID.
        process_message(&rct_msg, &verifier_store, &mut kevers).unwrap();
        assert!(verifier_store.get_receipts(&ctrl_said).unwrap().is_some());
        assert_eq!(kevers[ctrl.prefix()].sn(), 0);
    }
}

/// A KEL with a recovery: `k = [R0]`, `n = [H(R1), H(K)]`. R0 signs ixn 1, 2
/// and 3; the recovery key K rotates at sn 2, superseding ixn 2 and 3; K then
/// signs a new ixn 3 after the rotation.
#[cfg(test)]
pub(crate) mod recovery_fixture {
    use crate::controller::{ControllerState, Inception, KeySigner, NextKey, Rotation, incept};
    use crate::hab::SignedEvent;
    use affinidi_keri_core::threshold::Threshold;
    use affinidi_keri_crypto::{Salter, Signer};

    pub(crate) struct RecoveryKel {
        pub prefix: String,
        pub icp: SignedEvent,
        pub ixn1: SignedEvent,
        pub ixn2: SignedEvent,
        pub ixn3: SignedEvent,
        pub rot2: SignedEvent,
        pub ixn3_after: SignedEvent,
        /// A different ixn at sn 1, signed by R0 (a fork by the retired key).
        pub ixn1_fork: SignedEvent,
    }

    fn key(seed: u8) -> Signer {
        Salter::new("0A", vec![seed; 16])
            .unwrap()
            .signer("A", "0", "low", true)
            .unwrap()
    }

    fn pk(s: &Signer) -> String {
        s.public_key().unwrap()
    }

    fn nt() -> Threshold {
        Threshold::from_json_value(&serde_json::json!([["1/2", "1"]])).unwrap()
    }

    fn ixn(state: &ControllerState, signer: &Signer, tag: &str) -> (SignedEvent, ControllerState) {
        let anchor = affinidi_keri_core::sad::SadValue::from_json_value(
            &serde_json::json!({ "d": format!("E{tag:_<43}") }),
        );
        let mut pending = state.interact(&[anchor]).unwrap();
        pending.sign_with(signer as &dyn KeySigner).unwrap();
        pending.finish().unwrap()
    }

    pub(crate) fn build() -> RecoveryKel {
        let (r0, r1, k, r2, k2) = (key(1), key(2), key(3), key(4), key(5));
        let mut pending = incept(&Inception::new(
            vec![pk(&r0)],
            Threshold::Simple(1),
            vec![NextKey::PublicKey(pk(&r1)), NextKey::PublicKey(pk(&k))],
            nt(),
        ))
        .unwrap();
        pending.sign_with(&r0 as &dyn KeySigner).unwrap();
        let (icp, s0) = pending.finish().unwrap();
        let (ixn1, s1) = ixn(&s0, &r0, "one");
        let (ixn1_fork, _) = ixn(&s0, &r0, "fork");
        let (ixn2, s2) = ixn(&s1, &r0, "two");
        let (ixn3, _) = ixn(&s2, &r0, "three");
        let mut pending = s1
            .rotate(
                &[pk(&r1), pk(&k)],
                &Rotation::new(
                    Threshold::Simple(1),
                    vec![NextKey::PublicKey(pk(&r2)), NextKey::PublicKey(pk(&k2))],
                    nt(),
                ),
            )
            .unwrap();
        pending.sign_with(&k as &dyn KeySigner).unwrap();
        let (rot2, s_rot) = pending.finish().unwrap();
        let (ixn3_after, _) = ixn(&s_rot, &k, "after");
        RecoveryKel {
            prefix: s0.prefix.clone(),
            icp,
            ixn1,
            ixn2,
            ixn3,
            rot2,
            ixn3_after,
            ixn1_fork,
        }
    }
}

#[cfg(test)]
mod superseded_tests {
    use super::*;
    use affinidi_keri_db::lmdb::LmdbStore;

    fn temp_store() -> (tempfile::TempDir, LmdbStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = LmdbStore::open(dir.path()).unwrap();
        (dir, store)
    }

    /// Write `event` the way `store_event` did before it dropped superseded
    /// entries: over the KEL and first-seen entries at its sn, nothing else.
    fn legacy_store(store: &LmdbStore, prefix: &str, sn: u64, composed: &[u8]) {
        let (parsed, _) = parser::parse_next(composed).unwrap();
        let said = parsed.serder.said().unwrap();
        let sigs: String = parsed
            .controller_sigs()
            .iter()
            .map(|s| s.qb64().unwrap())
            .collect();
        store.put_event(&said, parsed.serder.raw()).unwrap();
        store.put_signatures(&said, sigs.as_bytes()).unwrap();
        store.append_kel(prefix, sn, &said).unwrap();
        store.put_first_seen(prefix, sn, &said).unwrap();
    }

    #[test]
    fn a_recovery_drops_the_events_it_supersedes_from_the_store() {
        let kel = recovery_fixture::build();
        let (_dir, store) = temp_store();
        let mut kevers = HashMap::new();
        for e in [&kel.icp, &kel.ixn1, &kel.ixn2, &kel.ixn3, &kel.rot2] {
            process_message(&e.composed, &store, &mut kevers).unwrap();
        }
        assert_eq!(kevers[&kel.prefix].sn(), 2);
        let saids: Vec<String> = store
            .get_kel(&kel.prefix)
            .unwrap()
            .into_iter()
            .map(|(_, s)| s)
            .collect();
        assert_eq!(
            saids,
            [
                kel.icp.said.clone(),
                kel.ixn1.said.clone(),
                kel.rot2.said.clone()
            ]
        );

        // The rebuilt key state is the rotation's, and the KEL continues.
        let rebuilt = load_kever(&kel.prefix, &store).unwrap().unwrap();
        assert_eq!(rebuilt.state().said, kel.rot2.said);
        let mut fresh = HashMap::new();
        process_message(&kel.ixn3_after.composed, &store, &mut fresh).unwrap();
        assert_eq!(fresh[&kel.prefix].sn(), 3);
    }

    /// Known limit of #38: a store that still holds the superseded ixn 3
    /// above the rotation could not be rebuilt, bricking the prefix.
    #[test]
    fn a_legacy_store_with_superseded_entries_still_rebuilds() {
        let kel = recovery_fixture::build();
        let (_dir, store) = temp_store();
        for (sn, e) in [&kel.icp, &kel.ixn1, &kel.ixn2, &kel.ixn3]
            .into_iter()
            .enumerate()
        {
            legacy_store(&store, &kel.prefix, sn as u64, &e.composed);
        }
        legacy_store(&store, &kel.prefix, 2, &kel.rot2.composed);
        assert_eq!(store.get_kel(&kel.prefix).unwrap().len(), 4);

        let rebuilt = load_kever(&kel.prefix, &store).unwrap().unwrap();
        assert_eq!(rebuilt.sn(), 2);
        assert_eq!(rebuilt.state().said, kel.rot2.said);

        // The next event after the rotation is accepted over the stale entry.
        let mut kevers = HashMap::new();
        process_message(&kel.ixn3_after.composed, &store, &mut kevers).unwrap();
        assert_eq!(
            store.get_kel_said(&kel.prefix, 3).unwrap().unwrap(),
            kel.ixn3_after.said
        );
        assert_eq!(load_kever(&kel.prefix, &store).unwrap().unwrap().sn(), 3);
    }

    /// An entry that chains to no event the KEL replaced is not superseded:
    /// the rebuild still fails closed.
    #[test]
    fn an_entry_that_chains_to_nothing_known_is_refused() {
        let kel = recovery_fixture::build();
        let (_dir, store) = temp_store();
        // ixn 3 sits above the rotation, with ixn 2 (its prior) never stored.
        legacy_store(&store, &kel.prefix, 0, &kel.icp.composed);
        legacy_store(&store, &kel.prefix, 1, &kel.ixn1.composed);
        legacy_store(&store, &kel.prefix, 2, &kel.rot2.composed);
        legacy_store(&store, &kel.prefix, 3, &kel.ixn3.composed);
        let err = load_kever(&kel.prefix, &store).unwrap_err().to_string();
        assert!(err.contains("neither the KEL's event"), "{err}");
    }
}
