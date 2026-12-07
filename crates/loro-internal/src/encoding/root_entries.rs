//! How many entries a root map holds once a blob is imported into an empty
//! document, read without building the map.
//!
//! A map's state is decoded whole on first touch, so a reader that bounds a
//! map by its length has already paid for every entry when it asks. This
//! reads the encoded state's entry count and, where the import replays ops,
//! the keys those ops set. Nothing is reserved from a declared count: what is
//! kept grows with the keys actually present in the bytes.

use bytes::Bytes;
use loro_common::{ContainerID, ContainerType, Counter, LoroError, LoroResult, PeerID};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::de::{
    self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor,
};

use super::fast_snapshot::{_decode_snapshot_bytes, decode_updates, Snapshot};
use super::{parse_header_and_body, EncodeMode};
use crate::op::InnerContent;
use crate::state::container_store::ContainerWrapper;
use crate::state::container_store::FRONTIERS_KEY;
use crate::utils::kv_wrapper::KvWrapper;
use crate::LoroDoc;

/// The deepest value nesting the count walks through.
const MAX_VALUE_DEPTH: usize = 512;

fn corrupt(what: &str) -> LoroError {
    LoroError::DecodeError(format!("count root entries: {what}").into_boxed_str())
}

/// The number of entries the root map `name` holds once `blob` is imported
/// into an empty document, counting keys whose value was deleted, which the
/// map keeps as well.
///
/// A snapshot is read from its encoded state; when its state is to be
/// recomputed on import, the keys its retained ops set are added. Updates
/// count the distinct keys their ops set on the map. An outdated encoding is
/// refused.
pub(crate) fn count_root_map_entries(blob: &[u8], name: &str) -> LoroResult<u64> {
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
            let Some(idx) = oplog.arena.id_to_idx(&target) else {
                return Ok(0);
            };
            let mut keys = FxHashSet::default();
            for c in changes.iter() {
                for op in c.ops().iter() {
                    if op.container == idx {
                        if let InnerContent::Map(set) = &op.content {
                            keys.insert(set.key.clone());
                        }
                    }
                }
            }
            Ok(keys.len() as u64)
        }
        EncodeMode::OutdatedRle | EncodeMode::OutdatedSnapshot | EncodeMode::Auto => {
            Err(LoroError::ImportUnsupportedEncodingMode)
        }
    }
}

fn count_in_snapshot(snapshot: Snapshot, target: &ContainerID) -> LoroResult<u64> {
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
    let shallow = !shallow_root_state_bytes.is_empty();
    if shallow {
        kv.import(shallow_root_state_bytes)
            .map_err(|e| LoroError::DecodeError(e.into_boxed_str()))?;
    }
    if let Some(state_bytes) = state_bytes {
        kv.import(state_bytes)
            .map_err(|e| LoroError::DecodeError(e.into_boxed_str()))?;
    }
    kv.remove(FRONTIERS_KEY);

    let mut op_keys = FxHashSet::default();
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
                let Some(idx) = oplog.arena.id_to_idx(target) else {
                    return;
                };
                for op in c.ops().iter() {
                    if op.container != idx || in_root(c.id.peer, op.counter) {
                        continue;
                    }
                    if let InnerContent::Map(set) = &op.content {
                        op_keys.insert(set.key.to_string());
                    }
                }
            },
        )?;
    }

    let Some(encoded) = kv.get(&target.to_bytes()) else {
        return Ok(op_keys.len() as u64);
    };
    let (kind, offset) = ContainerWrapper::kind_and_payload_offset(&encoded)?;
    if kind != ContainerType::Map {
        return Err(corrupt("the root map's state is not a map"));
    }
    let payload = encoded
        .get(offset..)
        .ok_or_else(|| corrupt("state payload out of range"))?;
    let in_state = count_map_state(payload, &mut op_keys)?;
    Ok(in_state + op_keys.len() as u64)
}

/// Counts the keys of an encoded map state (`MapState::encode_snapshot_fast`:
/// the live entries as a postcard map, then the deleted keys as a postcard
/// sequence), removing each from `others` so what is left there is new.
fn count_map_state(payload: &[u8], others: &mut FxHashSet<String>) -> LoroResult<u64> {
    let mut de = postcard::Deserializer::from_bytes(payload);
    let live = (&mut de)
        .deserialize_map(KeysVisitor {
            others: &mut *others,
        })
        .map_err(|_| corrupt("map value"))?;
    let deleted = (&mut de)
        .deserialize_seq(DeletedKeysVisitor { others })
        .map_err(|_| corrupt("deleted keys"))?;
    live.checked_add(deleted)
        .ok_or_else(|| corrupt("entry count overflow"))
}

struct KeysVisitor<'a> {
    others: &'a mut FxHashSet<String>,
}

impl<'de> Visitor<'de> for KeysVisitor<'_> {
    type Value = u64;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a map of values")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<u64, A::Error> {
        let mut n = 0u64;
        while let Some(key) = map.next_key::<&str>()? {
            self.others.remove(key);
            map.next_value_seed(SkipValue { depth: 0 })?;
            n += 1;
        }
        Ok(n)
    }
}

struct DeletedKeysVisitor<'a> {
    others: &'a mut FxHashSet<String>,
}

impl<'de> Visitor<'de> for DeletedKeysVisitor<'_> {
    type Value = u64;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a sequence of keys")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<u64, A::Error> {
        let mut n = 0u64;
        while let Some(key) = seq.next_element::<&str>()? {
            self.others.remove(key);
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
