//! Parser for KERI message streams.
//!
//! Handles parsing of concatenated KERI messages from raw byte streams,
//! extracting events and their attached signatures grouped by CESR
//! counter codes.

use affinidi_cesr::Indexer;
use affinidi_cesr::tables::{hardage, indexer_sizage};
use affinidi_keri_crypto::Siger;

use crate::counter_table::{CounterTable, GroupKind, read_counter};
use crate::error::CoreError;
use crate::serder::Serder;

/// Maximum number of primitives allowed per attachment group.
/// Prevents memory exhaustion from malicious counter values.
const MAX_ATTACHMENT_COUNT: usize = 4096;

/// Maximum nesting depth of attached-material (`-V` / `-C`) wrapper groups.
///
/// Real streams nest at most one or two levels; each level costs one Rust
/// stack frame, so without a bound a few kilobytes of nested wrappers
/// overflow the stack and abort the process before any signature is checked.
pub const MAX_ATTACHMENT_NESTING: usize = 8;

/// Minimum size in bytes of a single CESR primitive (smallest qb64 code).
const MIN_PRIMITIVE_SIZE: usize = 4;

/// A receipt couple: (prefix qb64, signature raw bytes).
type ReceiptCouple = (String, Vec<u8>);

/// A transferable indexed signature group: a signature made by a transferable
/// identifier, carried with the point in that identifier's KEL that authorises
/// it.
///
/// This is how a `did:webs` designated-aliases ACDC is signed by the AID that
/// issued it, so it is what an `alsoKnownAs` list has to be verified against.
#[derive(Debug, Clone)]
pub struct TransIdxSigGroup {
    /// The signing identifier's prefix, qb64.
    pub prefix: String,
    /// The sequence number of the establishment event, qb64.
    pub sn: String,
    /// The SAID of the establishment event, qb64.
    pub said: String,
    /// The indexed signatures made under that key state.
    pub sigs: Vec<Siger>,
}

/// One disclosed blinded state (a `BlindedStateQuadruples` item), each
/// field kept as qb64 exactly as it appeared in the stream.
///
/// Its BLID is the SAID of the four fields concatenated, with `blid` itself
/// dummied; [`crate::registry`] recomputes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindedState {
    /// The BLID: the SAID of this block.
    pub blid: String,
    /// The UUID salting the block, or the empty primitive (`1AAP`).
    pub uuid: String,
    /// The transaction ACDC's SAID, or the empty primitive for a placeholder.
    pub acdc: String,
    /// The transaction state as a CESR label (`0Missued`, `Yrevoked`), or
    /// the empty primitive for a placeholder.
    pub state: String,
}

/// A parsed message consisting of a serialized event and its attachments.
#[derive(Debug)]
pub struct ParsedMessage {
    /// The serialized event.
    pub serder: Serder,
    /// Attached signature groups, receipts, etc.
    pub attachments: Vec<Attachment>,
}

/// An attachment group parsed from the CESR stream following a message body.
///
/// Counter codes are interpreted against the message's [`CounterTable`]; see
/// that type for why the same code means different things in KERI 1.x and 2.x.
#[derive(Debug)]
#[non_exhaustive]
pub enum Attachment {
    /// Controller indexed signatures.
    ControllerSigs(Vec<Siger>),
    /// Witness indexed signatures.
    WitnessSigs(Vec<Siger>),
    /// Non-transferable receipt couples: (witness prefix qb64, signature raw).
    ReceiptCouples(Vec<ReceiptCouple>),
    /// First seen replay couples, kept as qb64: (sequence number, datetime).
    FirstSeenReplayCouples(Vec<(String, String)>),
    /// Seal source couples, kept as qb64: (sequence number, event SAID).
    ///
    /// This is the delegator anchor attached to a delegated event.
    SealSourceCouples(Vec<(String, String)>),
    /// Transferable indexed signature groups.
    TransIdxSigGroups(Vec<TransIdxSigGroup>),
    /// Disclosed blinded states of a blindable registry update (2.x `-a`).
    BlindedStates(Vec<BlindedState>),
}

impl ParsedMessage {
    /// The controller signatures attached to this message, if any.
    pub fn controller_sigs(&self) -> &[Siger] {
        self.attachments
            .iter()
            .find_map(|a| match a {
                Attachment::ControllerSigs(sigs) => Some(sigs.as_slice()),
                _ => None,
            })
            .unwrap_or(&[])
    }

    /// The seal source couples attached to this message, if any.
    ///
    /// A delegated event carries its delegator anchor here.
    pub fn seal_source_couples(&self) -> &[(String, String)] {
        self.attachments
            .iter()
            .find_map(|a| match a {
                Attachment::SealSourceCouples(couples) => Some(couples.as_slice()),
                _ => None,
            })
            .unwrap_or(&[])
    }

    /// The transferable indexed signature groups attached to this message.
    pub fn trans_idx_sig_groups(&self) -> &[TransIdxSigGroup] {
        self.attachments
            .iter()
            .find_map(|a| match a {
                Attachment::TransIdxSigGroups(groups) => Some(groups.as_slice()),
                _ => None,
            })
            .unwrap_or(&[])
    }
}

/// Parse the next message from a byte stream.
///
/// The stream is read as a stream of its own: it is in CESR genus 1.x unless
/// it opens with a genus-version counter (`-_AAA…`), which this consumes
/// (did:webs on KERI v2, P1). To keep the genus across messages, use
/// [`parse_all`].
///
/// Returns the parsed message and the number of bytes consumed.
///
/// # Errors
/// Returns `CoreError::ParseError` if the stream cannot be parsed.
pub fn parse_next(stream: &[u8]) -> Result<(ParsedMessage, usize), CoreError> {
    let mut genus = CounterTable::V1;
    parse_next_inner(stream, 0, &mut genus, &mut Text::new(stream))
}

/// The CESR text of a buffer: from any position, the run of ASCII bytes
/// there, as `&str`.
///
/// Attachments are CESR text (Base64, so ASCII); message bodies need not be
/// (CBOR, MessagePack, UTF-8 JSON). Each run is found and checked once, then
/// sliced for every message and group in it, so reading a stream costs time
/// linear in its length: checking the rest of the stream per group or per
/// item made it quadratic, before any signature was checked.
struct Text<'a> {
    buf: &'a [u8],
    /// Where `run` starts in `buf`.
    from: usize,
    /// ASCII from `from` up to the next non-ASCII byte or the end.
    run: &'a str,
}

impl<'a> Text<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            from: 0,
            run: "",
        }
    }

    /// The text of the buffer from `at` up to its next non-ASCII byte.
    fn at(&mut self, at: usize) -> &'a str {
        let at = at.min(self.buf.len());
        if at < self.from || at > self.from + self.run.len() {
            let tail = &self.buf[at..];
            let len = tail
                .iter()
                .position(|b| !b.is_ascii())
                .unwrap_or(tail.len());
            self.from = at;
            // ASCII is UTF-8, so this cannot fail.
            self.run = std::str::from_utf8(&tail[..len]).unwrap_or_default();
        }
        &self.run[at - self.from..]
    }
}

/// Parse the message at `start` of `buf`, reading its attachments from
/// `text`, which is over `buf`.
fn parse_next_inner<'a>(
    buf: &'a [u8],
    start: usize,
    genus: &mut CounterTable,
    text: &mut Text<'a>,
) -> Result<(ParsedMessage, usize), CoreError> {
    let stream = &buf[start..];
    let mut offset = 0;
    // Genus-version counters before the message switch the stream's genus.
    while stream[offset..].starts_with(b"-_") {
        let counter = read_counter(&stream[offset..])?;
        let (major, _minor) = counter.genus_version().ok_or_else(|| {
            CoreError::ParseError(format!(
                "{:?} is not a genus-version counter this parser knows",
                counter.code
            ))
        })?;
        *genus = CounterTable::for_genus(major)?;
        offset += counter.size;
    }
    let rest = &stream[offset..];
    let Some(&first) = rest.first() else {
        return Err(CoreError::ParseError("empty stream".into()));
    };

    // A message body is a JSON, CBOR or MessagePack map, or (in a 2.x
    // stream) a CESR-native group.
    if first == b'{' || is_cbor_start(first) || is_msgpack_start(first) {
        let (msg, consumed) = parse_next_sad(rest, *genus, |at| text.at(start + offset + at))?;
        Ok((msg, offset + consumed))
    } else if first == b'-' {
        let counter = read_counter(rest)?;
        let base = counter.code.trim_start_matches('-');
        if *genus == CounterTable::V2 && matches!(base, "F" | "G") {
            // keripy CounterCodex_2_0: FixBodyGroup, MapBodyGroup. A native
            // CESR body (P8).
            let (msg, consumed) = parse_next_sad(rest, *genus, |at| text.at(start + offset + at))?;
            return Ok((msg, offset + consumed));
        }
        Err(match (*genus, base) {
            (CounterTable::V2, "B" | "H") | (CounterTable::V1, "U" | "W") => {
                CoreError::Unsupported(format!(
                    "enclosed message group {:?} in a {genus:?} stream",
                    counter.code
                ))
            }
            _ => CoreError::ParseError(format!(
                "a {genus:?} stream has counter {:?} where a message was expected",
                counter.code
            )),
        })
    } else {
        Err(CoreError::ParseError(format!(
            "unrecognized stream start byte: 0x{first:02x}"
        )))
    }
}

/// Parse all messages from a byte stream.
///
/// The stream starts in CESR genus 1.x; a genus-version counter anywhere
/// between messages switches it (P1, P2).
///
/// # Errors
/// Returns `CoreError::ParseError` if any message cannot be parsed. A frame
/// that cannot be read fails the whole stream: nothing is skipped (P3).
pub fn parse_all(stream: &[u8]) -> Result<Vec<ParsedMessage>, CoreError> {
    let mut messages = Vec::new();
    let mut offset = 0;
    let mut genus = CounterTable::V1;
    let mut text = Text::new(stream);

    while offset < stream.len() {
        // Skip any whitespace between messages
        while offset < stream.len() && stream[offset].is_ascii_whitespace() {
            offset += 1;
        }
        if offset >= stream.len() {
            break;
        }
        // A genus-version counter at the very end announces nothing.
        if stream[offset..].starts_with(b"-_") {
            let counter = read_counter(&stream[offset..])?;
            if offset + counter.size == stream.len() {
                break;
            }
        }

        let (msg, consumed) = parse_next_inner(stream, offset, &mut genus, &mut text)?;
        if consumed == 0 {
            return Err(CoreError::ParseError(
                "parse_next consumed zero bytes".into(),
            ));
        }
        messages.push(msg);
        offset += consumed;
    }

    Ok(messages)
}

/// Parse a message body (JSON, CBOR, MessagePack or native CESR) followed by
/// CESR attachments, read in the stream's genus. `text_at(n)` is the CESR
/// text of `stream` from byte `n`.
fn parse_next_sad<'a>(
    stream: &[u8],
    genus: CounterTable,
    text_at: impl FnOnce(usize) -> &'a str,
) -> Result<(ParsedMessage, usize), CoreError> {
    let serder = Serder::from_raw(stream)?;
    let msg_size = serder.size();

    // Attachments follow the stream's genus, and the body carries its own
    // version: keripy republishes v1 events in a 2.x stream with 2.x
    // attachments (P2). The reverse — a version 2 message in a 1.x stream —
    // has no attachment table that could be right for it, so it is refused.
    if let Some(v) = serder.version.as_ref()
        && v.major >= 2
        && genus == CounterTable::V1
    {
        return Err(CoreError::ParseError(format!(
            "a version {}.{} message in a CESR 1.x stream: a 2.x stream opens with \
             the genus-version counter {}",
            v.major,
            v.minor,
            CounterTable::V2.genus_counter()
        )));
    }

    // CESR text is Base64, so all of it is ASCII: the attachments are read
    // from the run of ASCII after the body, and so no slice can land inside
    // a multi-byte character. What follows the run is the next message.
    let text = text_at(msg_size);
    let (attachments, att_consumed) = parse_attachments(text, genus, 0).map_err(|e| {
        // A group cut short by a non-ASCII byte: say so.
        if msg_size + text.len() < stream.len() {
            CoreError::ParseError(format!(
                "attachment data contains non-ASCII bytes at offset {}: {e}",
                msg_size + text.len()
            ))
        } else {
            e
        }
    })?;

    let total_consumed = msg_size + att_consumed;
    Ok((
        ParsedMessage {
            serder,
            attachments,
        },
        total_consumed,
    ))
}

/// Parse CESR attachment groups from the stream following a message body.
///
/// `table` decides what each counter code means and what its count counts;
/// see [`CounterTable`].
///
/// A counter code this parser does not model is an error: a group of unknown
/// shape has unknown length, so nothing after it could be located.
///
/// `depth` is the number of attached-material wrappers enclosing `data`; a
/// wrapper nested deeper than [`MAX_ATTACHMENT_NESTING`] is refused.
///
/// Returns the parsed attachments and the number of bytes consumed.
fn parse_attachments(
    text: &str,
    table: CounterTable,
    depth: usize,
) -> Result<(Vec<Attachment>, usize), CoreError> {
    let data = text.as_bytes();
    let mut attachments = Vec::new();
    let mut offset = 0;

    // A genus-version counter ends this message's attachments: it opens the
    // next run of the stream.
    while offset < data.len() && data[offset] == b'-' && !data[offset..].starts_with(b"-_") {
        // In a 2.x stream a message body group opens the next message: a
        // native CESR body (P8).
        if table == CounterTable::V2
            && read_counter(&data[offset..])
                .is_ok_and(|c| matches!(c.code.trim_start_matches('-'), "F" | "G"))
        {
            break;
        }
        let (group, consumed) = parse_group(&text[offset..], table, depth)?;
        offset += consumed;
        match group {
            Group::One(a) => attachments.push(a),
            Group::Many(inner) => attachments.extend(inner),
        }
    }

    Ok((attachments, offset))
}

/// One counted group: a single attachment, or the contents of a nested
/// attachment group.
enum Group {
    One(Attachment),
    Many(Vec<Attachment>),
}

/// Parse the counted group at the head of `data`, returning it and the bytes
/// it occupies.
fn parse_group(data: &str, table: CounterTable, depth: usize) -> Result<(Group, usize), CoreError> {
    let counter = read_counter(data.as_bytes())?;
    let mut offset = counter.size;
    let code = counter.code.clone();
    let count = counter.count;

    let Some(kind) = GroupKind::classify(&code, table) else {
        return Err(CoreError::ParseError(format!(
            "unrecognised attachment counter code {code:?} for {table:?}; \
             refusing to guess its length"
        )));
    };

    let body = &data[offset..];
    let group = match kind {
        GroupKind::AttachedMaterialQuadlets => {
            // The count is in quadlets of nested attachment material. Recurse
            // into exactly that span so a wrapper cannot swallow the groups
            // that follow it, nor stop short of its own.
            // Each level is a stack frame: bound the depth so a stream of
            // nested wrappers cannot overflow the stack.
            let depth = depth + 1;
            if depth > MAX_ATTACHMENT_NESTING {
                return Err(CoreError::NestingTooDeep {
                    max: MAX_ATTACHMENT_NESTING,
                });
            }
            let span = quadlet_span(body, count)?;
            let (inner, consumed) = parse_attachments(&body[..span], table, depth)?;
            if consumed != span {
                return Err(CoreError::ParseError(format!(
                    "attachment group declared {span} bytes but its contents \
                     accounted for {consumed}"
                )));
            }
            offset += span;
            return Ok((Group::Many(inner), offset));
        }
        GroupKind::ControllerIdxSigs => {
            let (sigs, n) = take(body, table, kind, count, parse_indexed_sig)?;
            offset += n;
            Attachment::ControllerSigs(sigs)
        }
        GroupKind::WitnessIdxSigs => {
            let (sigs, n) = take(body, table, kind, count, parse_indexed_sig)?;
            offset += n;
            Attachment::WitnessSigs(sigs)
        }
        GroupKind::NonTransReceiptCouples => {
            let (couples, n) = take(body, table, kind, count, parse_receipt_couple)?;
            offset += n;
            Attachment::ReceiptCouples(couples)
        }
        GroupKind::FirstSeenReplayCouples => {
            let (couples, n) = take(body, table, kind, count, parse_qb64_pair)?;
            offset += n;
            Attachment::FirstSeenReplayCouples(couples)
        }
        GroupKind::SealSourceCouples => {
            let (couples, n) = take(body, table, kind, count, parse_qb64_pair)?;
            offset += n;
            Attachment::SealSourceCouples(couples)
        }
        GroupKind::BlindedStateQuadruples => {
            let (states, n) = take(body, table, kind, count, parse_blinded_state)?;
            offset += n;
            Attachment::BlindedStates(states)
        }
        GroupKind::TransIdxSigGroups => {
            let (groups, n) = take(body, table, kind, count, |d| {
                parse_trans_idx_sig_group(d, table)
            })?;
            offset += n;
            Attachment::TransIdxSigGroups(groups)
        }
        // Modelled in the code table but not parsed. Refused exactly like an
        // unrecognised code rather than skipped, because its internal shape
        // is what determines its length.
        _ => {
            return Err(CoreError::ParseError(format!(
                "attachment group {code:?} ({kind:?}) is not yet supported; \
                 refusing to guess its length"
            )));
        }
    };
    Ok((Group::One(group), offset))
}

/// The byte length of `count` quadlets, checked against what is available.
fn quadlet_span(data: &str, count: usize) -> Result<usize, CoreError> {
    let span = count
        .checked_mul(4)
        .ok_or_else(|| CoreError::ParseError(format!("quadlet count {count} overflows")))?;
    if span > data.len() {
        return Err(CoreError::ParseError(format!(
            "attachment group of {span} bytes extends past the stream ({} bytes available)",
            data.len()
        )));
    }
    Ok(span)
}

/// Read the items of a group with `item`: `count` of them where the table
/// counts items, or exactly `count` quadlets' worth where it counts quadlets.
fn take<T>(
    data: &str,
    table: CounterTable,
    kind: GroupKind,
    count: usize,
    item: impl Fn(&str) -> Result<(T, usize), CoreError>,
) -> Result<(Vec<T>, usize), CoreError> {
    let mut items = Vec::new();
    let mut offset = 0;
    if table.counts_quadlets(kind) {
        let span = quadlet_span(data, count)?;
        while offset < span {
            if items.len() >= MAX_ATTACHMENT_COUNT {
                return Err(CoreError::ParseError(format!(
                    "{kind:?} holds more than {MAX_ATTACHMENT_COUNT} items"
                )));
            }
            let (it, n) = item(&data[offset..span])?;
            items.push(it);
            offset += n;
        }
        if offset != span {
            return Err(CoreError::ParseError(format!(
                "{kind:?} declared {span} bytes but its items accounted for {offset}"
            )));
        }
    } else {
        if count > MAX_ATTACHMENT_COUNT {
            return Err(CoreError::ParseError(format!(
                "{kind:?} count {count} exceeds maximum of {MAX_ATTACHMENT_COUNT}"
            )));
        }
        if count * MIN_PRIMITIVE_SIZE > data.len() {
            return Err(CoreError::ParseError(format!(
                "{kind:?} count {count} requires at least {} bytes, but only {} available",
                count * MIN_PRIMITIVE_SIZE,
                data.len()
            )));
        }
        for _ in 0..count {
            let (it, n) = item(&data[offset..])?;
            items.push(it);
            offset += n;
        }
    }
    Ok((items, offset))
}

/// Parse one transferable indexed signature group: a (prefix, sequence
/// number, event SAID) triple followed by exactly one nested
/// controller-indexed-signature group.
fn parse_trans_idx_sig_group(
    text: &str,
    table: CounterTable,
) -> Result<(TransIdxSigGroup, usize), CoreError> {
    let mut offset = 0;
    let (prefix, n) = parse_matter_qb64(&text[offset..], 0, "transferable sig group prefix")?;
    offset += n;
    let (sn, n) = parse_matter_qb64(&text[offset..], 0, "transferable sig group sn")?;
    offset += n;
    let (said, n) = parse_matter_qb64(&text[offset..], 0, "transferable sig group said")?;
    offset += n;

    let counter = read_counter(&text.as_bytes()[offset..])?;
    if GroupKind::classify(&counter.code, table) != Some(GroupKind::ControllerIdxSigs) {
        return Err(CoreError::ParseError(format!(
            "transferable sig group has {:?} where indexed signatures were expected",
            counter.code
        )));
    }
    offset += counter.size;
    let (sigs, n) = take(
        &text[offset..],
        table,
        GroupKind::ControllerIdxSigs,
        counter.count,
        parse_indexed_sig,
    )?;
    offset += n;
    if sigs.is_empty() {
        return Err(CoreError::ParseError(
            "transferable sig group carries no signatures".into(),
        ));
    }
    Ok((
        TransIdxSigGroup {
            prefix,
            sn,
            said,
            sigs,
        },
        offset,
    ))
}

/// Parse a pair of fixed-size qb64 primitives, as strings: the couple-shaped
/// groups (first seen replay, seal source) whose members are plain Matter
/// primitives.
fn parse_qb64_pair(text: &str) -> Result<((String, String), usize), CoreError> {
    let (first, a) = parse_matter_qb64(text, 0, "couple first member")?;
    let (second, b) = parse_matter_qb64(&text[a..], 0, "couple second member")?;
    Ok(((first, second), a + b))
}

/// Parse one blinded state quadruple: BLID, UUID, transaction ACDC SAID and
/// state, each a fixed-size qb64 primitive.
fn parse_blinded_state(text: &str) -> Result<(BlindedState, usize), CoreError> {
    let (blid, a) = parse_matter_qb64(text, 0, "blinded state BLID")?;
    let (uuid, b) = parse_matter_qb64(&text[a..], 0, "blinded state UUID")?;
    let (acdc, c) = parse_matter_qb64(&text[a + b..], 0, "blinded state ACDC")?;
    let (state, d) = parse_matter_qb64(&text[a + b + c..], 0, "blinded state state")?;
    Ok((
        BlindedState {
            blid,
            uuid,
            acdc,
            state,
        },
        a + b + c + d,
    ))
}

/// Parse one indexed signature.
fn parse_indexed_sig(text: &str) -> Result<(Siger, usize), CoreError> {
    let first_char = text
        .chars()
        .next()
        .ok_or_else(|| CoreError::ParseError("empty data for indexed sig".into()))?;
    // Indexer codes have their own code lengths: `2A…` is a two-character
    // code here, where the primitive table would read four.
    let hs = affinidi_cesr::tables::indexer_hardage(first_char).ok_or_else(|| {
        CoreError::ParseError(format!(
            "unknown hardage for char '{first_char}' in indexed sig"
        ))
    })?;
    if hs > text.len() {
        return Err(CoreError::ParseError("truncated indexer code".into()));
    }
    let code = &text[..hs];
    let sizage = indexer_sizage(code)
        .ok_or_else(|| CoreError::ParseError(format!("unknown indexer code: {code}")))?;
    if sizage.fs > text.len() {
        return Err(CoreError::ParseError(format!(
            "truncated indexed sig: need {}, have {}",
            sizage.fs,
            text.len()
        )));
    }
    let indexer = Indexer::from_qb64(&text[..sizage.fs])
        .map_err(|e| CoreError::ParseError(format!("failed to parse indexer: {e}")))?;
    let siger = Siger::new(
        indexer.code(),
        indexer.index(),
        indexer.ondex(),
        indexer.raw().to_vec(),
    )
    .map_err(CoreError::Crypto)?;
    Ok((siger, sizage.fs))
}

/// Parse one receipt couple (prefix + non-indexed signature).
fn parse_receipt_couple(text: &str) -> Result<(ReceiptCouple, usize), CoreError> {
    let (prefix_qb64, a) = parse_matter_qb64(text, 0, "prefix")?;
    let (sig_qb64, b) = parse_matter_qb64(&text[a..], 0, "signature")?;
    let sig_matter = affinidi_cesr::Matter::from_qb64(&sig_qb64)
        .map_err(|e| CoreError::ParseError(format!("failed to parse sig matter: {e}")))?;
    Ok(((prefix_qb64, sig_matter.raw().to_vec()), a + b))
}

/// The value of a sequence number as an attachment carries it: a 1.x
/// `Seqner` (`0A`, 16 bytes) or a 2.x `Number` (`M`, `0H`, `R`, `N`).
///
/// A transferable signature group names its establishment event by sequence
/// number and SAID; a verifier must check both, as keripy does, or a group
/// naming the wrong sequence number verifies here and nowhere else.
///
/// # Errors
/// Returns [`CoreError::ParseError`] for any other code, a malformed
/// primitive, or a value that does not fit 64 bits.
pub fn number_value(qb64: &str) -> Result<u64, CoreError> {
    let (hs, fs, raw_len) = match qb64.get(..2) {
        Some("0A") => (2, 24, 16),
        Some("0H") => (2, 8, 4),
        _ => match qb64.get(..1) {
            Some("M") => (1, 4, 2),
            Some("R") => (1, 8, 5),
            Some("N") => (1, 12, 8),
            _ => {
                return Err(CoreError::ParseError(format!(
                    "{qb64:?} is not a sequence number"
                )));
            }
        },
    };
    if qb64.len() != fs {
        return Err(CoreError::ParseError(format!(
            "sequence number {qb64:?} is not {fs} characters"
        )));
    }
    // The code stands in for leading zero bits: decode with it zeroed, and
    // keep the trailing raw bytes.
    let text = format!("{}{}", "A".repeat(hs), &qb64[hs..]);
    let bytes = affinidi_cesr::codec::b64_decode(&text)
        .map_err(|e| CoreError::ParseError(format!("sequence number {qb64:?}: {e}")))?;
    let raw = &bytes[bytes.len() - raw_len..];
    let (high, low) = raw.split_at(raw.len().saturating_sub(8));
    if high.iter().any(|b| *b != 0) || bytes[..bytes.len() - raw_len].iter().any(|b| *b != 0) {
        return Err(CoreError::ParseError(format!(
            "sequence number {qb64:?} does not fit 64 bits"
        )));
    }
    Ok(low.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b)))
}

/// Full sizes of fixed-size Matter codes `affinidi-cesr` 0.1.3 does not know
/// but KERI attachments carry: keripy's Number codes (`coring.py`, `NumDex`),
/// which a 2.x first-seen replay couple uses for its ordinal (`MAAA`).
fn extra_matter_size(code: &str) -> Option<usize> {
    Some(match code {
        "M" => 4,  // Short
        "0H" => 8, // Long
        "R" => 8,  // Tall
        "N" => 12, // Big
        "S" => 16, // Large
        "T" => 20, // Great
        "U" => 24, // Vast
        // keripy codes affinidi-cesr 0.1.3 does not know, used by blinded
        // registry state (keripy core/coring.py MtrDex, b70986f).
        "a" => 44,    // Salt_256 (a blinded state's UUID)
        "1AAP" => 4,  // Empty
        "0J" => 4,    // Tag1
        "0K" => 4,    // Tag2
        "X" => 4,     // Tag3
        "0L" => 8,    // Tag5
        "0M" => 8,    // Tag6
        "Y" => 8,     // Tag7
        "1AAN" => 12, // Tag8
        _ => return None,
    })
}

/// Parse a single Matter primitive qb64 string from text data.
/// Returns the qb64 string and the number of characters consumed.
fn parse_matter_qb64(text: &str, index: usize, name: &str) -> Result<(String, usize), CoreError> {
    use affinidi_cesr::tables::matter_sizage;

    let first_char = text
        .chars()
        .next()
        .ok_or_else(|| CoreError::ParseError(format!("empty data for {name} at couple {index}")))?;

    let hs = hardage(first_char).ok_or_else(|| {
        CoreError::ParseError(format!("unknown hardage for char '{first_char}' in {name}"))
    })?;

    if text.len() < hs {
        return Err(CoreError::ParseError(format!(
            "truncated {name} code at couple {index}"
        )));
    }

    let code = &text[..hs];
    let fs = match matter_sizage(code) {
        Some(sizage) if sizage.fs > 0 => sizage.fs,
        Some(_) => {
            return Err(CoreError::ParseError(format!(
                "variable-length {name} not supported in attachment couples"
            )));
        }
        None => extra_matter_size(code).ok_or_else(|| {
            CoreError::ParseError(format!("unknown matter code: {code} for {name}"))
        })?,
    };

    if text.len() < fs {
        return Err(CoreError::ParseError(format!(
            "truncated {name}: need {fs}, have {}",
            text.len()
        )));
    }

    Ok((text[..fs].to_string(), fs))
}

/// Check if a byte is a CBOR map start.
fn is_cbor_start(b: u8) -> bool {
    matches!(b, 0xa0..=0xb7 | 0xb8 | 0xb9 | 0xba | 0xbb | 0xbf)
}

/// Check if a byte is a MessagePack map start.
fn is_msgpack_start(b: u8) -> bool {
    matches!(b, 0x80..=0x8f | 0xde | 0xdf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composer;
    use crate::said;
    use crate::version::SerializationKind;
    use affinidi_keri_crypto::{Diger, Signer};

    #[test]
    fn test_parse_next_json_no_attachments() {
        let sad = crate::sad!({
            "v": "KERI10JSON000000_",
            "t": "icp",
            "d": "",
            "i": "",
            "s": "0",
            "kt": "1",
            "k": ["DKey"],
            "nt": "1",
            "n": ["EDigest"],
            "bt": "0",
            "b": [],
            "c": [],
            "a": []
        });
        let serder = Serder::new(SerializationKind::Json, sad).unwrap();
        let raw = serder.raw().to_vec();

        let (parsed, consumed) = parse_next(&raw).unwrap();
        assert_eq!(consumed, raw.len());
        assert_eq!(parsed.serder.ilk().unwrap(), "icp");
        assert!(parsed.attachments.is_empty());
    }

    /// A JSON `icp` body followed by `depth` nested attached-material
    /// wrappers, the innermost empty. Built inside out so it stays linear.
    fn nested_wrapper_stream(depth: usize) -> Vec<u8> {
        let sad = crate::sad!({
            "v": "KERI10JSON000000_",
            "t": "icp",
            "d": "",
            "i": "",
            "s": "0",
            "kt": "1",
            "k": ["DKey"],
            "nt": "1",
            "n": ["EDigest"],
            "bt": "0",
            "b": [],
            "c": [],
            "a": []
        });
        let serder = Serder::new(SerializationKind::Json, sad).unwrap();
        let kind = GroupKind::AttachedMaterialQuadlets;
        // Counters from innermost to outermost; each counts the quadlets of
        // everything it wraps.
        let mut counters = Vec::with_capacity(depth);
        let mut wrapped = 0usize;
        for _ in 0..depth {
            let counter = kind.counter(CounterTable::V1, wrapped / 4).unwrap();
            wrapped += counter.len();
            counters.push(counter);
        }
        let mut out = serder.raw().to_vec();
        for counter in counters.iter().rev() {
            out.extend_from_slice(counter.as_bytes());
        }
        out
    }

    #[test]
    fn nested_attachment_groups_within_limit_parse() {
        let stream = nested_wrapper_stream(MAX_ATTACHMENT_NESTING);
        let (parsed, consumed) = parse_next(&stream).unwrap();
        assert_eq!(consumed, stream.len());
        assert!(parsed.attachments.is_empty());
    }

    #[test]
    fn nested_attachment_groups_beyond_limit_are_refused() {
        let stream = nested_wrapper_stream(MAX_ATTACHMENT_NESTING + 1);
        assert!(matches!(
            parse_next(&stream),
            Err(CoreError::NestingTooDeep {
                max: MAX_ATTACHMENT_NESTING
            })
        ));
    }

    /// Regression (RL-01 / KERI-02): ten thousand nested wrappers used to
    /// overflow the stack and abort the process. They must return an error.
    #[test]
    fn deeply_nested_attachment_groups_return_error_not_abort() {
        let stream = nested_wrapper_stream(10_000);
        // A small stack, so an unbounded recursion would certainly overflow.
        let result = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let next = matches!(parse_next(&stream), Err(CoreError::NestingTooDeep { .. }));
                let all = matches!(parse_all(&stream), Err(CoreError::NestingTooDeep { .. }));
                next && all
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(result);
    }

    /// A signed JSON `icp` and one controller signature group for it.
    fn signed_icp() -> (Vec<u8>, String) {
        let signer = Signer::new("A", [7u8; 32].to_vec()).unwrap();
        let mut sad = crate::sad!({
            "v": "KERI10JSON000000_",
            "t": "icp",
            "d": "",
            "i": "",
            "s": "0",
            "kt": "1",
            "k": [signer.verfer().qb64().unwrap()],
            "nt": "1",
            "n": ["EDigest"],
            "bt": "0",
            "b": [],
            "c": [],
            "a": []
        });
        said::compute_said(&mut sad, "d", "E", SerializationKind::Json).unwrap();
        let serder = Serder::new(SerializationKind::Json, sad).unwrap();
        let sig = signer.sign_indexed(serder.raw(), 0, false).unwrap();
        let composed = composer::compose_event(&serder, &[sig]).unwrap();
        let group = String::from_utf8(composed[serder.size()..].to_vec()).unwrap();
        (serder.raw().to_vec(), group)
    }

    /// Streams of about `size` bytes shaped for each path that used to
    /// rescan the rest of the stream: many messages, many groups after one
    /// body, many empty (four-byte) groups, and many items in count-mode
    /// groups.
    fn bulky_streams(size: usize) -> [Vec<u8>; 4] {
        let (body, group) = signed_icp();
        let sig = &group[4..];

        let mut messages = Vec::new();
        while messages.len() < size {
            messages.extend_from_slice(&body);
            messages.extend_from_slice(group.as_bytes());
        }

        let mut groups = body.clone();
        while groups.len() < size {
            groups.extend_from_slice(group.as_bytes());
        }

        let empty = GroupKind::AttachedMaterialQuadlets
            .counter(CounterTable::V1, 0)
            .unwrap();
        let mut empties = body.clone();
        while empties.len() < size {
            empties.extend_from_slice(empty.as_bytes());
        }

        let mut items = body;
        let per_group = 512;
        let counter = GroupKind::ControllerIdxSigs
            .counter(CounterTable::V1, per_group)
            .unwrap();
        while items.len() < size {
            items.extend_from_slice(counter.as_bytes());
            for _ in 0..per_group {
                items.extend_from_slice(sig.as_bytes());
            }
        }
        [messages, groups, empties, items]
    }

    /// The fastest of five timed parses of `stream`, which must succeed.
    fn parse_time(stream: &[u8]) -> std::time::Duration {
        (0..5)
            .map(|_| {
                let start = std::time::Instant::now();
                let parsed = parse_all(stream).unwrap();
                let took = start.elapsed();
                assert!(!parsed.is_empty());
                took
            })
            .min()
            .unwrap()
    }

    /// Regression (VLM-4617 / FTL-32282): each attachment group, and each
    /// item of a count-mode group, rechecked the rest of the stream for
    /// non-ASCII bytes, so parsing cost grew with the square of the stream:
    /// about 10 s for 1.1 MB in release mode, before any signature check.
    ///
    /// Parsing eight times the bytes must cost about eight times as much.
    /// The bound allows three times that for noise; quadratic cost would be
    /// sixty-four times.
    #[test]
    fn parsing_cost_is_linear_in_the_stream() {
        const SMALL: usize = 128 * 1024;
        const LARGE: usize = 8 * SMALL; // 1 MiB
        for (shape, (small, large)) in ["messages", "groups", "empty groups", "items"]
            .into_iter()
            .zip(bulky_streams(SMALL).into_iter().zip(bulky_streams(LARGE)))
        {
            let ratio = parse_time(&large).as_secs_f64() / parse_time(&small).as_secs_f64();
            let bytes = large.len() as f64 / small.len() as f64;
            assert!(
                ratio < 3.0 * bytes,
                "{shape}: {} bytes took {ratio:.1}x as long as {} bytes",
                large.len(),
                small.len()
            );
        }
    }

    /// Attachments are ASCII, but what follows them is the next message,
    /// which need not be: a UTF-8 JSON body after an attached message parses.
    #[test]
    fn a_non_ascii_body_after_attachments_parses() {
        let (body, group) = signed_icp();
        let mut stream = body;
        stream.extend_from_slice(group.as_bytes());
        let mut sad = crate::sad!({
            "v": "KERI10JSON000000_",
            "t": "rpy",
            "d": "",
            "dt": "2026-12-07T00:00:00.000000+00:00",
            "r": "/end/role/add",
            "a": {"name": "caf\u{e9}"}
        });
        said::compute_said(&mut sad, "d", "E", SerializationKind::Json).unwrap();
        let rpy = Serder::new(SerializationKind::Json, sad).unwrap();
        assert!(!rpy.raw().is_ascii());
        stream.extend_from_slice(rpy.raw());
        stream.extend_from_slice(group.as_bytes());
        let parsed = parse_all(&stream).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].attachments.len(), 1);
    }

    #[test]
    fn test_parse_all_empty() {
        let result = parse_all(&[]);
        assert!(result.is_ok());
        assert!(result.unwrap().is_empty());
    }

    #[test]
    fn test_compose_parse_roundtrip() {
        let signer = Signer::new("A", [42u8; 32].to_vec()).unwrap();
        let verfer_qb64 = signer.verfer().qb64().unwrap();

        let next_digest = Diger::from_data("E", verfer_qb64.as_bytes())
            .unwrap()
            .qb64()
            .unwrap();

        let mut sad = crate::sad!({
            "v": "KERI10JSON000000_",
            "t": "icp",
            "d": "",
            "i": "",
            "s": "0",
            "kt": "1",
            "k": [verfer_qb64],
            "nt": "1",
            "n": [next_digest],
            "bt": "0",
            "b": [],
            "c": [],
            "a": []
        });
        said::compute_said(&mut sad, "d", "E", SerializationKind::Json).unwrap();
        let serder = Serder::new(SerializationKind::Json, sad).unwrap();

        let sig = signer.sign_indexed(serder.raw(), 0, false).unwrap();
        let composed = composer::compose_event(&serder, &[sig]).unwrap();

        // Parse it back
        let (parsed, consumed) = parse_next(&composed).unwrap();
        assert_eq!(consumed, composed.len());
        assert_eq!(parsed.serder.ilk().unwrap(), "icp");
        assert_eq!(parsed.attachments.len(), 1);

        match &parsed.attachments[0] {
            Attachment::ControllerSigs(sigers) => {
                assert_eq!(sigers.len(), 1);
                assert_eq!(sigers[0].index(), 0);
            }
            other => panic!("expected ControllerSigs, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_all_multiple_messages() {
        let signer = Signer::new("A", [7u8; 32].to_vec()).unwrap();
        let verfer_qb64 = signer.verfer().qb64().unwrap();
        let next_digest = Diger::from_data("E", verfer_qb64.as_bytes())
            .unwrap()
            .qb64()
            .unwrap();

        let mut sad = crate::sad!({
            "v": "KERI10JSON000000_",
            "t": "icp",
            "d": "",
            "i": "",
            "s": "0",
            "kt": "1",
            "k": [verfer_qb64],
            "nt": "1",
            "n": [next_digest],
            "bt": "0",
            "b": [],
            "c": [],
            "a": []
        });
        said::compute_said(&mut sad, "d", "E", SerializationKind::Json).unwrap();
        let serder = Serder::new(SerializationKind::Json, sad).unwrap();
        let sig = signer.sign_indexed(serder.raw(), 0, false).unwrap();

        let msg1 = composer::compose_event(&serder, std::slice::from_ref(&sig)).unwrap();
        let msg2 = composer::compose_event(&serder, std::slice::from_ref(&sig)).unwrap();

        let mut combined = msg1;
        combined.extend_from_slice(&msg2);

        let messages = parse_all(&combined).unwrap();
        assert_eq!(messages.len(), 2);
    }

    #[test]
    fn test_parse_next_empty_stream() {
        assert!(parse_next(&[]).is_err());
    }

    #[test]
    fn test_parse_next_unknown_start() {
        assert!(parse_next(&[0x00]).is_err());
    }

    #[test]
    fn test_non_ascii_attachment_returns_error() {
        // Build a valid JSON event body, then append a counter + non-ASCII bytes.
        // This reproduces the PoC: a -D counter followed by multi-byte UTF-8.
        let mut sad = crate::sad!({
            "v": "KERI10JSON000000_",
            "t": "icp",
            "d": "",
            "i": "",
            "s": "0",
            "kt": "1",
            "k": ["DKey"],
            "nt": "1",
            "n": ["EDigest"],
            "bt": "0",
            "b": [],
            "c": [],
            "a": []
        });
        crate::said::compute_said(&mut sad, "d", "E", SerializationKind::Json).unwrap();
        let serder = Serder::new(SerializationKind::Json, sad).unwrap();
        let mut payload = serder.raw().to_vec();

        // Append a -D counter (count=1) then non-ASCII bytes that would panic
        // on byte-offset slicing without the ASCII guard.
        // -DAAB is counter code "-D" with count 1 in qb64.
        payload.extend_from_slice(b"-DAAB");
        // 'é' is 0xC3 0xA9 (2-byte UTF-8) — slicing at byte 2 inside it panics.
        payload.extend_from_slice(b"0\xc3\xa9AAAAAAAAAA");

        let result = parse_next(&payload);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("non-ASCII"),
            "expected non-ASCII error, got: {err}"
        );
    }
}
