//! Regression (KERI-D03): `IssuerLog::replay` verified a witnessed KEL
//! without checking its witness threshold.

use affinidi_keri::controller::{Inception, KeySigner, NextKey, incept};
use affinidi_keri_core::parser::{Attachment, parse_all};
use affinidi_keri_core::registry::IssuerLog;
use affinidi_keri_core::threshold::Threshold;
use affinidi_keri_crypto::{Salter, Signer};

fn key(seed: u8) -> Signer {
    Salter::new("0A", vec![seed; 16])
        .unwrap()
        .signer("A", "0", "low", true)
        .unwrap()
}

fn witness(seed: u8) -> Signer {
    Signer::new_with_transferable("A", vec![seed; 32], false).unwrap()
}

#[test]
fn replay_enforces_the_witness_threshold() {
    let (k0, k1) = (key(1), key(2));
    let (w1, w2) = (witness(10), witness(11));
    let backers = vec![w1.verfer().qb64().unwrap(), w2.verfer().qb64().unwrap()];
    let mut pending = incept(
        &Inception::new(
            vec![k0.public_key().unwrap()],
            Threshold::Simple(1),
            vec![NextKey::PublicKey(k1.public_key().unwrap())],
            Threshold::Simple(1),
        )
        .with_backers(backers.clone(), 2),
    )
    .unwrap();
    pending.sign_with(&k0 as &dyn KeySigner).unwrap();
    let (icp, state) = pending.finish().unwrap();
    let couple = |w: &Signer| {
        (
            w.verfer().qb64().unwrap(),
            w.sign(&icp.raw).unwrap().raw().to_vec(),
        )
    };

    let unwitnessed = parse_all(&icp.composed).unwrap();
    let err = IssuerLog::replay(&unwitnessed, &state.prefix).unwrap_err();
    assert!(err.to_string().contains("witnessed by 0"), "{err}");

    // One receipt of two, then a duplicate of it: still short.
    let mut short = parse_all(&icp.composed).unwrap();
    short[0]
        .attachments
        .push(Attachment::ReceiptCouples(vec![couple(&w1), couple(&w1)]));
    assert!(IssuerLog::replay(&short, &state.prefix).is_err());

    // A receipt by a key that is not a backer does not count.
    let mut stranger = parse_all(&icp.composed).unwrap();
    stranger[0]
        .attachments
        .push(Attachment::ReceiptCouples(vec![
            couple(&w1),
            couple(&witness(12)),
        ]));
    assert!(IssuerLog::replay(&stranger, &state.prefix).is_err());

    // A forged signature does not count.
    let mut forged = parse_all(&icp.composed).unwrap();
    let (pfx, _) = couple(&w2);
    forged[0].attachments.push(Attachment::ReceiptCouples(vec![
        couple(&w1),
        (pfx, w2.sign(b"other").unwrap().raw().to_vec()),
    ]));
    assert!(IssuerLog::replay(&forged, &state.prefix).is_err());

    let mut witnessed = parse_all(&icp.composed).unwrap();
    witnessed[0]
        .attachments
        .push(Attachment::ReceiptCouples(vec![couple(&w1), couple(&w2)]));
    let log = IssuerLog::replay(&witnessed, &state.prefix).unwrap();
    assert_eq!(log.prefix(), state.prefix);
}
