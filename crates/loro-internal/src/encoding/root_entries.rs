//! How many entries a root map holds once a blob is imported into an empty
//! document, live and removed, read without building the map.
//!
//! A map's state is decoded whole on first touch, so a reader that bounds a
//! map by its length has already paid for every entry when it asks. This
//! reads the encoded state's entry counts and, where the import replays ops,
//! which value each key those ops set ends at. Nothing is reserved from a
//! declared count: what is kept grows with the keys actually present in the
//! bytes.

use bytes::Bytes;
use loro_common::{ContainerID, ContainerType, Counter, Lamport, LoroError, LoroResult, PeerID};
use rustc_hash::FxHashMap;
use serde::de::{
    self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor,
};

use super::fast_snapshot::{_decode_snapshot_bytes, decode_updates, Snapshot};
use super::{parse_header_and_body, EncodeMode};
use crate::change::Change;
use crate::container::idx::ContainerIdx;
use crate::op::InnerContent;
use crate::state::container_store::ContainerWrapper;
use crate::state::container_store::FRONTIERS_KEY;
use crate::utils::kv_wrapper::KvWrapper;
use crate::LoroDoc;

/// The deepest value nesting the count walks through.
const MAX_VALUE_DEPTH: usize = 512;

/// A root map's entries once a blob is imported into an empty document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RootMapEntries {
    /// Keys that hold a value.
    pub live: u64,
    /// Keys whose value was deleted: the map keeps them, and builds them on
    /// first touch like the rest.
    pub removed: u64,
}

impl RootMapEntries {
    fn add(&mut self, live: bool) {
        if live {
            self.live += 1;
        } else {
            self.removed += 1;
        }
    }
}

/// Which write a key ends at: its lamport and peer, the order Loro's map
/// keeps the greatest of, and whether that write set a value.
#[derive(Debug, Clone, Copy)]
struct Write {
    lamport: Lamport,
    peer: PeerID,
    live: bool,
}

impl Write {
    fn wins_over(&self, other: &Write) -> bool {
        (self.lamport, self.peer) > (other.lamport, other.peer)
    }
}

fn corrupt(what: &str) -> LoroError {
    LoroError::DecodeError(format!("count root entries: {what}").into_boxed_str())
}

/// The entries the root map `name` holds once `blob` is imported into an
/// empty document.
///
/// A snapshot is read from its encoded state; when its state is to be
/// recomputed on import, the writes its retained ops make are applied to it.
/// Updates count the keys their ops set, by each key's last write. An
/// outdated encoding is refused.
pub(crate) fn count_root_map_entries(blob: &[u8], name: &str) -> LoroResult<RootMapEntries> {
    let parsed = parse_header_and_body(blob, false)?;
    let target = ContainerID::new_root(name, ContainerType::Map);
    match parsed.mode {
        EncodeMode::FastSnapshot => {
            let snapshot = _decode_snapshot_bytes(Bytes::copy_from_slice(parsed.body))?;
            count_in_snapshot(snapshot, &target)
        }
        EncodeMode::FastUpdates => {
            let doc = LoroDoc::new();
            let mut oplog = doc.oplog.lock();
            let changes = decode_updates(&mut oplog, Bytes::copy_from_slice(parsed.body))?;
            let mut writes = FxHashMap::default();
            if let Some(idx) = oplog.arena.id_to_idx(&target) {
                for c in changes.iter() {
                    last_writes(c, idx, &|_, _| false, &mut writes);
                }
            }
            let mut entries = RootMapEntries::default();
            for write in writes.values() {
                entries.add(write.live);
            }
            Ok(entries)
        }
        EncodeMode::OutdatedRle | EncodeMode::OutdatedSnapshot | EncodeMode::Auto => {
            Err(LoroError::ImportUnsupportedEncodingMode)
        }
    }
}

/// Folds the map writes `c` makes on `idx` into `writes`, keeping each key's
/// greatest, and skipping ops `skip` names by peer and counter.
fn last_writes(
    c: &Change,
    idx: ContainerIdx,
    skip: &dyn Fn(PeerID, Counter) -> bool,
    writes: &mut FxHashMap<String, Write>,
) {
    for op in c.ops().iter() {
        if op.container != idx || skip(c.id.peer, op.counter) {
            continue;
        }
        let InnerContent::Map(set) = &op.content else {
            continue;
        };
        let offset = u32::try_from(op.counter.saturating_sub(c.id.counter)).unwrap_or(0);
        let write = Write {
            lamport: c.lamport.saturating_add(offset),
            peer: c.id.peer,
            live: set.value.is_some(),
        };
        match writes.get_mut(set.key.as_str()) {
            Some(held) if !write.wins_over(held) => {}
            Some(held) => *held = write,
            None => {
                writes.insert(set.key.to_string(), write);
            }
        }
    }
}

fn count_in_snapshot(snapshot: Snapshot, target: &ContainerID) -> LoroResult<RootMapEntries> {
    let Snapshot {
        oplog_bytes,
        state_bytes,
        shallow_root_state_bytes,
    } = snapshot;
    // Which state the import keeps (fast_snapshot::decode_snapshot_inner):
    // the state bytes alone for a full snapshot; for a shallow one, the
    // shallow root's state with the state bytes laid over it, or, without
    // state bytes, the root's state with the retained ops replayed on it.
    let replays_ops = !shallow_root_state_bytes.is_empty() && state_bytes.is_none();
    let kv = KvWrapper::new_mem();
    if !shallow_root_state_bytes.is_empty() {
        kv.import(shallow_root_state_bytes)
            .map_err(|e| LoroError::DecodeError(e.into_boxed_str()))?;
    }
    if let Some(state_bytes) = state_bytes {
        kv.import(state_bytes)
            .map_err(|e| LoroError::DecodeError(e.into_boxed_str()))?;
    }
    kv.remove(FRONTIERS_KEY);

    let mut writes = FxHashMap::default();
    if replays_ops {
        let doc = LoroDoc::new();
        let mut oplog = doc.oplog.lock();
        oplog.decode_change_store(oplog_bytes)?;
        // Ops up to the shallow root are in the root's state already; only
        // those after it are replayed, so only their blocks are decoded.
        let mut root: FxHashMap<PeerID, Counter> = oplog
            .shallow_since_vv()
            .iter()
            .map(|(peer, counter)| (*peer, *counter))
            .collect();
        for id in oplog.shallow_since_frontiers().iter() {
            let end = root.entry(id.peer).or_default();
            *end = (*end).max(id.counter.saturating_add(1));
        }
        let in_root =
            |peer: PeerID, counter: Counter| counter < root.get(&peer).copied().unwrap_or(0);
        oplog.change_store().try_visit_imported_changes(
            &|peer, end| !in_root(peer, end.saturating_sub(1)),
            &mut |c| {
                if let Some(idx) = oplog.arena.id_to_idx(target) {
                    last_writes(c, idx, &in_root, &mut writes);
                }
            },
        )?;
    }

    let mut entries = RootMapEntries::default();
    if let Some(encoded) = kv.get(&target.to_bytes()) {
        let (kind, offset) = ContainerWrapper::kind_and_payload_offset(&encoded)?;
        if kind != ContainerType::Map {
            return Err(corrupt("the root map's state is not a map"));
        }
        let payload = encoded
            .get(offset..)
            .ok_or_else(|| corrupt("state payload out of range"))?;
        entries = count_map_state(payload, &mut writes)?;
    }
    for write in writes.values() {
        entries.add(write.live);
    }
    Ok(entries)
}

/// Counts the keys of an encoded map state (`MapState::encode_snapshot_fast`:
/// the live entries as a postcard map, the deleted keys as a postcard
/// sequence, a peer table, then each key's peer index and lamport in key
/// order). A key `writes` holds a later write for counts as that write ends
/// it and leaves `writes`, so what is left there is new keys.
fn count_map_state(
    payload: &[u8],
    writes: &mut FxHashMap<String, Write>,
) -> LoroResult<RootMapEntries> {
    let keep = !writes.is_empty();
    let mut de = postcard::Deserializer::from_bytes(payload);
    let mut keys: Vec<(&str, bool)> = Vec::new();
    let live = (&mut de)
        .deserialize_map(KeysVisitor {
            keys: keep.then_some(&mut keys),
        })
        .map_err(|_| corrupt("map value"))?;
    let removed = (&mut de)
        .deserialize_seq(DeletedKeysVisitor {
            keys: keep.then_some(&mut keys),
        })
        .map_err(|_| corrupt("deleted keys"))?;
    if !keep {
        return Ok(RootMapEntries { live, removed });
    }

    let mut rest: &[u8] = de.finalize().map_err(|_| corrupt("map value"))?;
    let peers = read_leb(&mut rest)?;
    let table_len = usize::try_from(peers)
        .ok()
        .and_then(|n| n.checked_mul(8))
        .filter(|len| *len <= rest.len())
        .ok_or_else(|| corrupt("peer table"))?;
    let (table, mut versions) = rest.split_at(table_len);
    let peer_at =
        |i: u64| -> LoroResult<PeerID> { peer_in(table, i).ok_or_else(|| corrupt("peer index")) };

    keys.sort_unstable_by(|a, b| a.0.cmp(b.0));
    let mut entries = RootMapEntries::default();
    for (key, live) in keys {
        let peer = peer_at(read_leb(&mut versions)?)?;
        let lamport =
            Lamport::try_from(read_leb(&mut versions)?).map_err(|_| corrupt("lamport"))?;
        let held = Write {
            lamport,
            peer,
            live,
        };
        match writes.remove(key) {
            Some(write) if write.wins_over(&held) => entries.add(write.live),
            _ => entries.add(live),
        }
    }
    Ok(entries)
}

/// The `i`th peer of a peer table of 8-byte little-endian ids; `None` for
/// an index past the table, however large, without overflowing.
fn peer_in(table: &[u8], i: u64) -> Option<PeerID> {
    let at = usize::try_from(i).ok()?.checked_mul(8)?;
    let end = at.checked_add(8)?;
    let bytes = table.get(at..end)?;
    <[u8; 8]>::try_from(bytes).ok().map(PeerID::from_le_bytes)
}

fn read_leb(bytes: &mut &[u8]) -> LoroResult<u64> {
    leb128::read::unsigned(bytes).map_err(|_| corrupt("integer"))
}

struct KeysVisitor<'a, 'de> {
    keys: Option<&'a mut Vec<(&'de str, bool)>>,
}

impl<'de> Visitor<'de> for KeysVisitor<'_, 'de> {
    type Value = u64;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a map of values")
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<u64, A::Error> {
        let mut n = 0u64;
        while let Some(key) = map.next_key::<&str>()? {
            if let Some(keys) = self.keys.as_mut() {
                keys.push((key, true));
            }
            map.next_value_seed(SkipValue { depth: 0 })?;
            n += 1;
        }
        Ok(n)
    }
}

struct DeletedKeysVisitor<'a, 'de> {
    keys: Option<&'a mut Vec<(&'de str, bool)>>,
}

impl<'de> Visitor<'de> for DeletedKeysVisitor<'_, 'de> {
    type Value = u64;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a sequence of keys")
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<u64, A::Error> {
        let mut n = 0u64;
        while let Some(key) = seq.next_element::<&str>()? {
            if let Some(keys) = self.keys.as_mut() {
                keys.push((key, false));
            }
            n += 1;
        }
        Ok(n)
    }
}

/// Reads past one `LoroValue` as its binary serde form writes it, keeping
/// nothing of it.
struct SkipValue {
    depth: usize,
}

const VALUE_VARIANTS: &[&str] = &[
    "Null",
    "Bool",
    "Double",
    "I32",
    "String",
    "List",
    "Map",
    "Container",
    "Binary",
];

impl<'de> DeserializeSeed<'de> for SkipValue {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        if self.depth > MAX_VALUE_DEPTH {
            return Err(de::Error::custom("value nested too deep"));
        }
        d.deserialize_enum("LoroValue", VALUE_VARIANTS, self)
    }
}

impl<'de> Visitor<'de> for SkipValue {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a LoroValue")
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<(), A::Error> {
        let (index, variant) = data.variant::<u32>()?;
        let inner = SkipValue {
            depth: self.depth + 1,
        };
        match index {
            0 => variant.unit_variant(),
            1 => variant.newtype_variant::<bool>().map(drop),
            2 => variant.newtype_variant::<f64>().map(drop),
            3 => variant.newtype_variant::<i64>().map(drop),
            4 => variant.newtype_variant::<&str>().map(drop),
            5 => variant.newtype_variant_seed(SkipList(inner)),
            6 => variant.newtype_variant_seed(SkipMap(inner)),
            7 => variant.newtype_variant::<ContainerID>().map(drop),
            8 => variant.newtype_variant_seed(SkipBytes),
            _ => Err(de::Error::custom("unknown value kind")),
        }
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq
            .next_element_seed(SkipValue { depth: self.depth })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_key::<&str>()?.is_some() {
            map.next_value_seed(SkipValue { depth: self.depth })?;
        }
        Ok(())
    }
}

struct SkipList(SkipValue);

impl<'de> DeserializeSeed<'de> for SkipList {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self.0)
    }
}

struct SkipMap(SkipValue);

impl<'de> DeserializeSeed<'de> for SkipMap {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self.0)
    }
}

struct SkipBytes;

impl<'de> DeserializeSeed<'de> for SkipBytes {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(SkipBytes)
    }
}

impl<'de> Visitor<'de> for SkipBytes {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("bytes")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element::<u8>()?.is_some() {}
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::peer_in;

    #[test]
    fn a_peer_index_past_the_table_is_none_however_large() {
        let table: Vec<u8> = (1u64..=2).flat_map(u64::to_le_bytes).collect();
        assert_eq!(peer_in(&table, 0), Some(1));
        assert_eq!(peer_in(&table, 1), Some(2));
        assert_eq!(peer_in(&table, 2), None);
        let last = (usize::MAX / 8) as u64;
        for i in [last - 1, last, last + 1, u64::MAX] {
            assert_eq!(peer_in(&table, i), None, "{i}");
        }
    }
}
