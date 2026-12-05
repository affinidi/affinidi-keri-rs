//! Serder: serialization/deserialization of KERI messages.
//!
//! Serder handles converting between raw bytes, JSON/CBOR/MGPK
//! representations, and structured KERI event objects. It wraps a
//! serialized event body and provides parsed access to common fields.

use crate::error::CoreError;
use crate::said;
use crate::version::{KERI_VER_FULLSIZE, SerializationKind, Version};

/// A KERI message serializer/deserializer.
///
/// Serder wraps a raw message and provides access to its parsed fields,
/// serialization kind, version, and SAID.
#[derive(Debug, Clone)]
pub struct Serder {
    /// The raw serialized bytes of the message.
    raw: Vec<u8>,
    /// The parsed version information.
    pub version: Option<Version>,
    /// The serialization kind (JSON, CBOR, or MessagePack).
    kind: SerializationKind,
    /// The parsed JSON value (the SAD).
    sad: crate::sad::SadValue,
}

impl Serder {
    /// Create a Serder by serializing a SAD (Self-Addressing Data) map.
    ///
    /// This method:
    /// 1. Computes the serialized form of the SAD.
    /// 2. Embeds the version string with the computed size.
    /// 3. Stores the raw bytes.
    ///
    /// The message is written in the SAD's member order, which is the order
    /// KERI requires: build it with [`sad!`](crate::sad!). A version string
    /// (`v` field) will be updated with the correct size.
    ///
    /// # Errors
    /// Returns `CoreError` if serialization fails.
    pub fn new(kind: SerializationKind, mut sad: crate::sad::SadValue) -> Result<Self, CoreError> {
        if kind == SerializationKind::Cesr {
            return Self::new_native(sad);
        }
        // First pass: serialize to compute size
        let raw = serialize_value(&sad, kind)?;

        // Parse or create version string
        let version = if let Some(v_str) = sad.get("v").and_then(|v| v.as_str()) {
            // Try to parse existing version string to get protocol/major/minor
            if let Ok(mut ver) = Version::parse_str(v_str) {
                // Update size to match actual serialized size
                ver.size = raw.len();
                Some(ver)
            } else {
                // Create a default version with the actual size
                Some(Version::default_v1(kind, raw.len()))
            }
        } else {
            None
        };

        // If we have a version, update the v field with the correct size and re-serialize
        if let Some(ref ver) = version {
            let vs = ver.to_version_string();
            if let Some(obj) = sad.as_object_mut() {
                obj.insert("v".into(), crate::sad::SadValue::String(vs));
            }

            // Re-serialize with the updated version string
            let raw = serialize_value(&sad, kind)?;

            // The size might have changed due to version string length change, iterate
            let mut final_ver = ver.clone();
            final_ver.size = raw.len();
            let final_vs = final_ver.to_version_string();

            if let Some(obj) = sad.as_object_mut() {
                obj.insert("v".into(), crate::sad::SadValue::String(final_vs));
            }

            let raw = serialize_value(&sad, kind)?;
            if raw.len() > final_ver.max_size() {
                return Err(CoreError::Validation(format!(
                    "a {}-byte message does not fit the size field of {}",
                    raw.len(),
                    final_ver.to_version_string()
                )));
            }

            return Ok(Self {
                raw,
                version: Some(final_ver),
                kind,
                sad,
            });
        }

        Ok(Self {
            raw,
            version,
            kind,
            sad,
        })
    }

    /// A native CESR message: its version string's size is the body's size,
    /// which the body itself does not carry.
    fn new_native(mut sad: crate::sad::SadValue) -> Result<Self, CoreError> {
        let raw = crate::native::dump(&sad, &[])?.into_bytes();
        let vs = sad
            .get("v")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CoreError::MissingField("v".into()))?;
        let mut version = Version::parse_str(vs)?;
        version.size = raw.len();
        if let Some(obj) = sad.as_object_mut() {
            obj.insert(
                "v".into(),
                crate::sad::SadValue::String(version.to_version_string()),
            );
        }
        Ok(Self {
            raw,
            version: Some(version),
            kind: SerializationKind::Cesr,
            sad,
        })
    }

    /// Create a Serder from raw bytes.
    ///
    /// Detects the serialization format from the first byte(s), parses the
    /// version string, and deserializes the body.
    ///
    /// # Errors
    /// Returns `CoreError` if the bytes cannot be parsed.
    pub fn from_raw(raw: &[u8]) -> Result<Self, CoreError> {
        if raw.is_empty() {
            return Err(CoreError::ParseError("empty input".into()));
        }

        // Sniff the format
        let kind = sniff_kind(raw)?;
        if kind == SerializationKind::Cesr {
            let (sad, version, size) = crate::native::load(raw)?;
            return Ok(Self {
                raw: raw[..size].to_vec(),
                version: Some(version),
                kind,
                sad,
            });
        }

        // For JSON/CBOR/MGPK, the version string is embedded in the `v` field,
        // not at the start of the raw bytes. We can try to extract the version
        // string from the raw bytes for non-JSON (CBOR/MGPK start with binary
        // markers), but for JSON we need to find the `v` field.
        //
        // Strategy: first try to find the version string at a known offset
        // in the raw bytes. For JSON, look for "KERI" or "ACDC" patterns.
        let version = extract_version_from_raw(raw, kind);

        // Determine how many bytes to consume
        let msg_len = if let Some(ref ver) = version {
            ver.size
        } else {
            raw.len()
        };

        if raw.len() < msg_len {
            return Err(CoreError::ParseError(format!(
                "raw data too short: {} bytes but version says {}",
                raw.len(),
                msg_len
            )));
        }

        let msg_bytes = &raw[..msg_len];

        // Deserialize to a JSON value
        let sad = deserialize_value(msg_bytes, kind)?;

        // The size that cut the message came from the first version-shaped
        // token in the window. It must be the message's own `v` field, or a
        // token placed before `v` would decide where this message ends.
        if let Some(ref scanned) = version {
            let declared = sad
                .get("v")
                .and_then(|v| v.as_str())
                .and_then(|vs| Version::parse_str(vs).ok());
            if declared.as_ref() != Some(scanned) {
                return Err(CoreError::InvalidVersion(
                    "the message's size was not read from its own `v` field".into(),
                ));
            }
        }

        // If we didn't get the version from raw scanning, try from the parsed SAD
        let version = version.or_else(|| {
            sad.get("v")
                .and_then(|v| v.as_str())
                .and_then(|vs| Version::parse_str(vs).ok())
        });

        Ok(Self {
            raw: msg_bytes.to_vec(),
            version,
            kind,
            sad,
        })
    }

    /// Create a Serder from an ordered SAD, serialized as JSON.
    ///
    /// # Errors
    /// Returns `CoreError` if the value is not a valid KERI message.
    pub fn from_sad(sad: crate::sad::SadValue) -> Result<Self, CoreError> {
        Self::new(SerializationKind::Json, sad)
    }

    /// The raw serialized bytes.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// The number of raw bytes.
    pub fn size(&self) -> usize {
        self.raw.len()
    }

    /// The serialization kind.
    pub fn kind(&self) -> SerializationKind {
        self.kind
    }

    /// The parsed JSON SAD (Self-Addressing Data).
    pub fn sad(&self) -> &crate::sad::SadValue {
        &self.sad
    }

    /// The SAID (self-addressing identifier / digest) of this message.
    pub fn said(&self) -> Result<String, CoreError> {
        self.sad
            .get("d")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| CoreError::MissingField("d".into()))
    }

    /// The event type (ilk) tag.
    pub fn ilk(&self) -> Result<String, CoreError> {
        self.sad
            .get("t")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| CoreError::MissingField("t".into()))
    }

    /// The identifier prefix.
    pub fn prefix(&self) -> Result<String, CoreError> {
        self.sad
            .get("i")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| CoreError::MissingField("i".into()))
    }

    /// The sequence number (parsed from hex string).
    pub fn sn(&self) -> Result<u64, CoreError> {
        self.sad
            .get("s")
            .and_then(|v| v.as_str())
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .ok_or_else(|| CoreError::MissingField("s".into()))
    }

    /// Take ownership of the parsed SAD, replacing it with
    /// [`SadValue::Null`](crate::sad::SadValue::Null), to avoid a clone.
    ///
    /// `raw()` still works afterwards, but `sad()` returns `Null` and the
    /// field accessors (`ilk()`, `prefix()`, `sn()`, `said()`), which read
    /// the SAD, fail.
    pub fn take_sad(&mut self) -> crate::sad::SadValue {
        std::mem::replace(&mut self.sad, crate::sad::SadValue::Null)
    }

    /// Verify the SAID of this message.
    ///
    /// # Errors
    /// Returns `CoreError::SaidMismatch` if the digest does not match.
    pub fn verify_said(&self, code: &str) -> Result<(), CoreError> {
        said::verify_said(&self.sad, "d", code, self.kind)
    }
}

/// Try to extract a version string from raw bytes.
///
/// For JSON, the version string appears inside `{"v":"KERI10JSON..."}` so we
/// scan for a known protocol prefix. For CBOR/MGPK, the version string
/// may also be embedded but we use the same scanning approach.
/// How far into a message to look for its version string.
///
/// The version string is the first field of every KERI and ACDC message, so it
/// sits within the first handful of bytes (`{"v":"` puts it at 6 in compact
/// JSON). Searching further is not merely wasteful — see
/// [`extract_version_from_raw`].
const VERSION_SEARCH_WINDOW: usize = 32;

/// Find the version string at the start of a message.
///
/// Only the first [`VERSION_SEARCH_WINDOW`] bytes are searched, and the
/// **earliest** protocol tag wins rather than a fixed protocol order.
///
/// Both of those matter. This used to scan the whole remaining buffer for
/// `KERI`, then `ACDC`, then `SAID` — so parsing an ACDC in a stream that
/// contained a KERI event *anywhere after it* found that later event's version
/// string and took its declared size for the ACDC. The ACDC was then sliced to
/// the wrong length and the whole stream failed to parse. Since the size drives
/// how the stream is cut into messages, a message could also steer how much of
/// the buffer a *different* message was read from.
///
/// Streams of exactly that shape are ordinary: a `did:webs` artifact carrying a
/// credential followed by further key events, or any vLEI chain.
fn extract_version_from_raw(data: &[u8], _kind: SerializationKind) -> Option<Version> {
    let window = &data[..data.len().min(VERSION_SEARCH_WINDOW)];
    let protocols = [b"KERI" as &[u8], b"ACDC", b"SAID"];

    let pos = protocols
        .iter()
        .filter_map(|proto| window.windows(proto.len()).position(|w| w == *proto))
        .min()?;

    // `Version::parse` tells the 17-character version 1 form from the
    // 19-character version 2 form by its terminator.
    if pos + KERI_VER_FULLSIZE > data.len() {
        return None;
    }
    Version::parse(&data[pos..]).ok()
}

/// Detect serialization kind from the first byte of raw data: a native CESR
/// body starts with its body group counter.
pub(crate) fn sniff_kind(data: &[u8]) -> Result<SerializationKind, CoreError> {
    if data.is_empty() {
        return Err(CoreError::ParseError("empty data".into()));
    }

    match data[0] {
        b'{' => Ok(SerializationKind::Json),
        b'-' => Ok(SerializationKind::Cesr),
        0xa0..=0xb7 | 0xb8 | 0xb9 | 0xba | 0xbb | 0xbf => Ok(SerializationKind::Cbor),
        0x80..=0x8f | 0xde | 0xdf => Ok(SerializationKind::MsgPack),
        _ => Err(CoreError::ParseError(format!(
            "cannot detect serialization kind from first byte: 0x{:02x}",
            data[0]
        ))),
    }
}

/// Serialize a crate::sad::SadValue to bytes in the specified format.
fn serialize_value(
    value: &crate::sad::SadValue,
    kind: SerializationKind,
) -> Result<Vec<u8>, CoreError> {
    match kind {
        SerializationKind::Json => serde_json::to_vec(value).map_err(CoreError::Json),
        SerializationKind::Cbor => {
            let mut buf = Vec::new();
            ciborium::into_writer(value, &mut buf).map_err(|e| CoreError::Cbor(e.to_string()))?;
            Ok(buf)
        }
        SerializationKind::MsgPack => {
            rmp_serde::to_vec(value).map_err(|e| CoreError::MsgPack(e.to_string()))
        }
        SerializationKind::Cesr => Ok(crate::native::dump(value, &[])?.into_bytes()),
    }
}

/// How deeply maps and arrays may nest in a CBOR or MessagePack body:
/// serde_json's limit, which a JSON body and a native one are held to. The
/// libraries' own defaults (256 for ciborium, 1024 for rmp-serde) let a small
/// untrusted message cost that many stack frames.
const MAX_NESTING: usize = 128;

/// Deserialize bytes to a crate::sad::SadValue from the specified format.
fn deserialize_value(
    data: &[u8],
    kind: SerializationKind,
) -> Result<crate::sad::SadValue, CoreError> {
    match kind {
        SerializationKind::Json => serde_json::from_slice(data).map_err(CoreError::Json),
        SerializationKind::Cbor => {
            ciborium::de::from_reader_with_recursion_limit(data, MAX_NESTING)
                .map_err(|e| CoreError::Cbor(e.to_string()))
        }
        SerializationKind::MsgPack => {
            let mut de = rmp_serde::Deserializer::from_read_ref(data);
            de.set_max_depth(MAX_NESTING);
            serde::Deserialize::deserialize(&mut de)
                .map_err(|e: rmp_serde::decode::Error| CoreError::MsgPack(e.to_string()))
        }
        SerializationKind::Cesr => Ok(crate::native::load(data)?.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression (KERI-D01): MessagePack and CBOR bodies nested to the
    /// libraries' limits (1024 and 256) rather than JSON's 128.
    #[test]
    fn binary_bodies_nest_no_deeper_than_json() {
        let nested = |depth: usize| {
            let mut v = serde_json::json!(0);
            for _ in 0..depth {
                v = serde_json::json!([v]);
            }
            crate::sad::SadValue::from_json_value(&serde_json::json!({ "a": v }))
        };
        for kind in [SerializationKind::MsgPack, SerializationKind::Cbor] {
            let ok = serialize_value(&nested(MAX_NESTING - 2), kind).unwrap();
            assert!(deserialize_value(&ok, kind).is_ok(), "{kind:?}");
            let deep = serialize_value(&nested(MAX_NESTING + 1), kind).unwrap();
            assert!(deserialize_value(&deep, kind).is_err(), "{kind:?}");
        }
    }

    /// Regression (KERI-B002): a version-shaped token before `v` decided the
    /// message's size and protocol.
    #[test]
    fn a_version_token_before_v_is_refused() {
        let build = |decoy: &str| {
            let template =
                format!("{{{decoy}\"v\":\"KERI10JSON000000_\",\"t\":\"rpy\",\"d\":\"x\"}}");
            let size = format!("{:06x}", template.len());
            template.replace("000000", &size)
        };
        // Control: the size comes from `v`.
        let plain = build("");
        assert!(Serder::from_raw(plain.as_bytes()).is_ok());

        let decoy = build("\"a\":\"ACDC10JSON000000_\",");
        let result = Serder::from_raw(decoy.as_bytes());
        assert!(
            matches!(result, Err(CoreError::InvalidVersion(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_serder_new_json() {
        let sad = crate::sad!({
            "v": "KERI10JSON000000_",
            "t": "icp",
            "d": "",
            "i": "",
            "s": "0"
        });

        let serder = Serder::new(SerializationKind::Json, sad).unwrap();

        // Should have raw bytes
        assert!(!serder.raw().is_empty());

        // Should have parsed version
        assert!(serder.version.is_some());
        let ver = serder.version.as_ref().unwrap();
        assert_eq!(ver.protocol, "KERI");
        assert_eq!(ver.kind, SerializationKind::Json);

        // Size in version should match raw size
        assert_eq!(ver.size, serder.raw().len());

        // Should be able to access fields
        assert_eq!(serder.ilk().unwrap(), "icp");
        assert_eq!(serder.sn().unwrap(), 0);
    }

    #[test]
    fn test_serder_from_raw_json() {
        // Create a valid one with correct size
        let sad = crate::sad!({
            "v": "KERI10JSON000000_",
            "t": "icp",
            "d": "",
            "i": "",
            "s": "0",
            "kt": "1",
            "k": []
        });

        let serder = Serder::new(SerializationKind::Json, sad).unwrap();
        let raw = serder.raw();

        // Now parse it back
        let serder2 = Serder::from_raw(raw).unwrap();
        assert_eq!(serder2.ilk().unwrap(), "icp");
        assert_eq!(serder2.kind(), SerializationKind::Json);
    }

    #[test]
    fn test_serder_from_json_value() {
        let sad = crate::sad!({
            "v": "KERI10JSON000000_",
            "t": "rot",
            "d": "SAID",
            "i": "PREFIX",
            "s": "1"
        });

        let serder = Serder::from_sad(sad).unwrap();
        assert_eq!(serder.ilk().unwrap(), "rot");
        assert_eq!(serder.prefix().unwrap(), "PREFIX");
        assert_eq!(serder.sn().unwrap(), 1);
        assert_eq!(serder.said().unwrap(), "SAID");
    }

    #[test]
    fn test_serder_version_size_correct() {
        let sad = crate::sad!({
            "v": "KERI10JSON000000_",
            "t": "icp",
            "d": "",
            "i": "",
            "s": "0"
        });

        let serder = Serder::new(SerializationKind::Json, sad).unwrap();
        let ver = serder.version.as_ref().unwrap();

        // The version size should match the actual raw byte count
        assert_eq!(ver.size, serder.raw().len());

        // Extract the version string from the v field in the SAD
        let v_str = serder.sad().get("v").unwrap().as_str().unwrap();
        let embedded_ver = Version::parse_str(v_str).unwrap();
        assert_eq!(embedded_ver.size, serder.raw().len());
        assert_eq!(embedded_ver.protocol, "KERI");
        assert_eq!(embedded_ver.kind, SerializationKind::Json);
    }

    #[test]
    fn test_serder_roundtrip() {
        let sad = crate::sad!({
            "v": "KERI10JSON000000_",
            "t": "ixn",
            "d": "DIGEST",
            "i": "PREFIX",
            "s": "a",
            "p": "PRIOR",
            "a": []
        });

        let serder = Serder::new(SerializationKind::Json, sad).unwrap();
        let raw = serder.raw().to_vec();

        let serder2 = Serder::from_raw(&raw).unwrap();
        assert_eq!(serder2.ilk().unwrap(), "ixn");
        assert_eq!(serder2.prefix().unwrap(), "PREFIX");
        assert_eq!(serder2.sn().unwrap(), 10); // 0xa = 10
    }

    #[test]
    fn a_version_2_message_round_trips() {
        let sad = crate::sad!({
            "v": "KERICAACAAJSONAAAA.",
            "t": "ixn",
            "d": "DIGEST",
            "i": "PREFIX",
            "s": "1",
            "p": "PRIOR",
            "a": []
        });
        let serder = Serder::new(SerializationKind::Json, sad).unwrap();
        let ver = serder.version.clone().unwrap();
        assert_eq!((ver.major, ver.genus), (2, Some((2, 0))));
        assert_eq!(ver.size, serder.raw().len());

        let parsed = Serder::from_raw(serder.raw()).unwrap();
        assert_eq!(parsed.version, Some(ver));
        assert_eq!(parsed.ilk().unwrap(), "ixn");
    }

    #[test]
    fn test_serder_empty_input() {
        assert!(Serder::from_raw(&[]).is_err());
    }

    #[test]
    fn test_serder_missing_fields() {
        let sad = crate::sad!({
            "v": "KERI10JSON000000_",
            "x": "no standard fields"
        });

        let serder = Serder::new(SerializationKind::Json, sad).unwrap();
        assert!(serder.ilk().is_err());
        assert!(serder.prefix().is_err());
        assert!(serder.sn().is_err());
        assert!(serder.said().is_err());
    }

    #[test]
    fn test_sniff_kind_json() {
        assert_eq!(
            sniff_kind(b"{\"v\":\"test\"}").unwrap(),
            SerializationKind::Json
        );
    }

    #[test]
    fn test_sniff_kind_cbor() {
        assert_eq!(sniff_kind(&[0xa2, 0x01]).unwrap(), SerializationKind::Cbor);
    }

    #[test]
    fn test_sniff_kind_msgpack() {
        assert_eq!(
            sniff_kind(&[0x82, 0xa1]).unwrap(),
            SerializationKind::MsgPack
        );
    }

    #[test]
    fn test_sniff_kind_unknown() {
        assert!(sniff_kind(&[0x00]).is_err());
    }

    /// Field order is part of a KERI message. These events are keripy's, from
    /// the did:webs reference implementation; neither is in alphabetical
    /// order (nor is the ixn's seal, `i`, `s`, `d`), so they verify only if
    /// parsing keeps the order the bytes had, whatever features `serde_json`
    /// was built with.
    #[test]
    fn a_keripy_event_out_of_alphabetical_order_verifies_and_round_trips() {
        let stream: &[u8] = include_bytes!("../tests/fixtures/did-webs-ENro7uf0.keri.cesr");
        let ixn_at = stream
            .windows(5)
            .enumerate()
            .skip(1)
            .find(|(_, w)| *w == b"{\"v\":")
            .map(|(i, _)| i)
            .expect("a second event");
        for (at, ilk) in [(0, "icp"), (ixn_at, "ixn")] {
            let serder = Serder::from_raw(&stream[at..]).unwrap();
            assert_eq!(serder.ilk().unwrap(), ilk);
            serder.verify_said("E").unwrap();
            let rewritten = serialize_value(serder.sad(), serder.kind()).unwrap();
            assert_eq!(
                rewritten,
                serder.raw(),
                "{ilk} was not written back as received"
            );
        }
    }
}
