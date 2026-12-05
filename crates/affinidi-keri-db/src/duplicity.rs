//! Duplicity evidence as a store holds it.
//!
//! A Judge that finds two different, valid events at one `(prefix, sn)`
//! records a [`DuplicityRecord`] (an entry of the Duplicitous Event Log, DEL)
//! and flags the prefix. Both are persisted, so a restarted Judge keeps its
//! verdicts.

use crate::error::DbError;

/// One entry of the Duplicitous Event Log: two different valid events at the
/// same `(prefix, sn)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicityRecord {
    /// The identifier prefix that committed duplicity.
    pub prefix: String,
    /// The sequence number at which the conflict occurred.
    pub sn: u64,
    /// The SAID of the first-seen event.
    pub first_seen_said: String,
    /// The SAID of the conflicting event.
    pub duplicitous_said: String,
    /// The raw serialized body of the first-seen event.
    pub first_seen_event: Vec<u8>,
    /// The raw serialized body of the conflicting event.
    pub duplicitous_event: Vec<u8>,
}

/// Format version of an encoded record.
const RECORD_V1: u8 = 1;

impl DuplicityRecord {
    /// Encode the record for storage: a version byte, `sn` as 8 big-endian
    /// bytes, then each field as a 4-byte big-endian length and its bytes.
    ///
    /// # Errors
    /// Returns [`DbError::Serialization`] if a field is longer than
    /// `u32::MAX` bytes.
    pub fn encode(&self) -> Result<Vec<u8>, DbError> {
        let fields: [&[u8]; 5] = [
            self.prefix.as_bytes(),
            self.first_seen_said.as_bytes(),
            self.duplicitous_said.as_bytes(),
            &self.first_seen_event,
            &self.duplicitous_event,
        ];
        let mut out = Vec::with_capacity(9 + fields.iter().map(|f| 4 + f.len()).sum::<usize>());
        out.push(RECORD_V1);
        out.extend_from_slice(&self.sn.to_be_bytes());
        for field in fields {
            let len = u32::try_from(field.len())
                .map_err(|_| DbError::Serialization("duplicity record field too large".into()))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(field);
        }
        Ok(out)
    }

    /// Decode a record written by [`encode`](Self::encode).
    ///
    /// # Errors
    /// Returns [`DbError::Serialization`] if the bytes are truncated, carry
    /// trailing data, name an unknown format version, or hold a non-UTF-8
    /// prefix or SAID.
    pub fn decode(bytes: &[u8]) -> Result<Self, DbError> {
        let bad = |what: &str| DbError::Serialization(format!("duplicity record: {what}"));
        let (&version, rest) = bytes.split_first().ok_or_else(|| bad("empty"))?;
        if version != RECORD_V1 {
            return Err(bad("unknown format version"));
        }
        let (sn, mut rest) = rest.split_at_checked(8).ok_or_else(|| bad("truncated"))?;
        let sn = u64::from_be_bytes(sn.try_into().map_err(|_| bad("truncated"))?);
        let mut next = || -> Result<Vec<u8>, DbError> {
            let (len, tail) = rest.split_at_checked(4).ok_or_else(|| bad("truncated"))?;
            let len = u32::from_be_bytes(len.try_into().map_err(|_| bad("truncated"))?);
            let len = usize::try_from(len).map_err(|_| bad("field too large"))?;
            let (field, tail) = tail.split_at_checked(len).ok_or_else(|| bad("truncated"))?;
            rest = tail;
            Ok(field.to_vec())
        };
        let text = |b: Vec<u8>| String::from_utf8(b).map_err(|_| bad("text field is not UTF-8"));
        let record = Self {
            prefix: text(next()?)?,
            sn,
            first_seen_said: text(next()?)?,
            duplicitous_said: text(next()?)?,
            first_seen_event: next()?,
            duplicitous_event: next()?,
        };
        if !rest.is_empty() {
            return Err(bad("trailing data"));
        }
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> DuplicityRecord {
        DuplicityRecord {
            prefix: "EPrefix".into(),
            sn: 7,
            first_seen_said: "EFirst".into(),
            duplicitous_said: "ESecond".into(),
            first_seen_event: b"{\"a\":1}".to_vec(),
            duplicitous_event: vec![0x00, 0xff, 0x10],
        }
    }

    #[test]
    fn a_record_round_trips() {
        let r = record();
        assert_eq!(DuplicityRecord::decode(&r.encode().unwrap()).unwrap(), r);
    }

    #[test]
    fn a_damaged_record_is_refused() {
        let bytes = record().encode().unwrap();
        for cut in 0..bytes.len() {
            assert!(DuplicityRecord::decode(&bytes[..cut]).is_err(), "cut {cut}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(DuplicityRecord::decode(&trailing).is_err());
        let mut version = bytes;
        version[0] = 2;
        assert!(DuplicityRecord::decode(&version).is_err());
    }
}
