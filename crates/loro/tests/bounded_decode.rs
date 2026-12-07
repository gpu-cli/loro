//! Reading a blob a peer sent costs what its bytes hold, not what it
//! declares: root map entries are counted without building the map, and a
//! declared list length is refused before anything is reserved for it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use loro::{ExportMode, LoroDoc, LoroValue};

struct Peak;

static WATCHING: AtomicBool = AtomicBool::new(false);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static LARGEST: AtomicUsize = AtomicUsize::new(0);
/// One measurement at a time: the counters are process-wide.
static MEASURING: Mutex<()> = Mutex::new(());

fn grew(size: usize) {
    let live = LIVE.fetch_add(size, Ordering::Relaxed) + size;
    if WATCHING.load(Ordering::Relaxed) {
        PEAK.fetch_max(live, Ordering::Relaxed);
        LARGEST.fetch_max(size, Ordering::Relaxed);
    }
}

// SAFETY: every call forwards to the system allocator unchanged; the
// counters never allocate.
unsafe impl GlobalAlloc for Peak {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grew(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        grew(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        grew(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Peak = Peak;

/// What `f` returns, the most bytes held at once above where it started,
/// and the largest single allocation it asked for.
fn measure<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    let _one = MEASURING.lock().unwrap_or_else(|e| e.into_inner());
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    LARGEST.store(0, Ordering::Relaxed);
    WATCHING.store(true, Ordering::Relaxed);
    let out = f();
    WATCHING.store(false, Ordering::Relaxed);
    let peak = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    (out, peak, LARGEST.load(Ordering::Relaxed))
}

/// The root map's entries as (live, removed).
fn count(blob: &[u8], name: &str) -> (u64, u64) {
    let entries = LoroDoc::count_root_entries(blob, name).unwrap();
    (entries.live, entries.removed)
}

fn doc_with(peer: u64, keys: impl IntoIterator<Item = String>) -> LoroDoc {
    let doc = LoroDoc::new();
    doc.set_peer_id(peer).unwrap();
    let frames = doc.get_map("frames");
    for key in keys {
        frames.insert(&key, 1).unwrap();
    }
    doc.commit();
    doc
}

/// The live keys an import of `blob` builds.
fn built(blob: &[u8], name: &str) -> u64 {
    let imported = LoroDoc::new();
    imported.import(blob).unwrap();
    imported.get_map(name).len() as u64
}

#[test]
fn counts_what_an_import_builds_in_every_export_mode() {
    let doc = doc_with(1, (0..10).map(|i| format!("f{i}")));
    doc.get_map("frames").delete("f0").unwrap();
    doc.get_map("links").insert("l", 1).unwrap();
    doc.commit();

    let snapshot = doc.export(ExportMode::Snapshot).unwrap();
    assert_eq!(count(&snapshot, "frames"), (9, 1));
    assert_eq!(count(&snapshot, "links"), (1, 0));
    assert_eq!(count(&snapshot, "absent"), (0, 0));

    let at_head = doc
        .export(ExportMode::shallow_snapshot(&doc.oplog_frontiers()))
        .unwrap();
    assert_eq!(count(&at_head, "frames"), (9, 1));

    let updates = doc.export(ExportMode::all_updates()).unwrap();
    assert_eq!(count(&updates, "frames"), (9, 1));
    assert_eq!(count(&updates, "links"), (1, 0));

    // A shallow snapshot whose import replays the ops after its root: three
    // new keys, one of them removed again, an old key removed, and the
    // removed one set again.
    let root = doc.oplog_frontiers();
    let frames = doc.get_map("frames");
    for key in ["n1", "n2", "n3", "f0"] {
        frames.insert(key, 2).unwrap();
        doc.commit();
    }
    for key in ["n1", "f5"] {
        frames.delete(key).unwrap();
        doc.commit();
    }
    let replayed = doc.export(ExportMode::shallow_snapshot(&root)).unwrap();
    assert_eq!(count(&replayed, "frames"), (11, 2));

    // Enough ops after the root that the export carries the latest state.
    for i in 0..2_000 {
        frames.insert(&format!("m{i}"), i).unwrap();
    }
    doc.commit();
    let overlaid = doc.export(ExportMode::shallow_snapshot(&root)).unwrap();
    assert_eq!(count(&overlaid, "frames"), (2_011, 2));

    for blob in [&snapshot, &at_head, &updates, &replayed, &overlaid] {
        assert_eq!(count(blob, "frames").0, built(blob, "frames"));
    }
    assert!(LoroDoc::count_root_entries(b"not a loro blob", "frames").is_err());
}

#[test]
fn the_last_write_to_a_key_decides_whether_it_is_live() {
    // Two peers write one key concurrently; the greater (lamport, peer)
    // wins, here a removal, and the other order a value.
    let a = doc_with(1, ["k".to_string()]);
    let b = LoroDoc::new();
    b.set_peer_id(2).unwrap();
    b.import(&a.export(ExportMode::all_updates()).unwrap())
        .unwrap();
    a.get_map("frames").insert("k", 3).unwrap();
    a.commit();
    b.get_map("frames").delete("k").unwrap();
    b.commit();
    let merged = LoroDoc::new();
    merged
        .import(&a.export(ExportMode::all_updates()).unwrap())
        .unwrap();
    merged
        .import(&b.export(ExportMode::all_updates()).unwrap())
        .unwrap();
    let live = merged.get_map("frames").len() as u64;
    let updates = merged.export(ExportMode::all_updates()).unwrap();
    assert_eq!(count(&updates, "frames"), (live, 1 - live));
    for blob in [
        merged.export(ExportMode::Snapshot).unwrap(),
        merged
            .export(ExportMode::shallow_snapshot(&merged.oplog_frontiers()))
            .unwrap(),
    ] {
        assert_eq!(count(&blob, "frames"), (live, 1 - live));
    }
}

#[test]
fn counts_a_packed_map_without_building_it() {
    const ENTRIES: usize = 50_000;
    let doc = doc_with(7, (0..ENTRIES).map(|i| format!("{i:x}")));
    let body = doc
        .export(ExportMode::shallow_snapshot(&doc.oplog_frontiers()))
        .unwrap();

    let (counted, count_peak, count_largest) = measure(|| count(&body, "frames"));
    assert_eq!(counted, (ENTRIES as u64, 0));
    let (built, import_peak, _) = measure(|| {
        let imported = LoroDoc::new();
        imported.import(&body).unwrap();
        let frames = imported.get_map("frames");
        let mut n = 0;
        frames.for_each(|_, _| n += 1);
        n
    });
    assert_eq!(built, ENTRIES);
    eprintln!(
        "{} bytes: counting peaked at {count_peak} (largest {count_largest}), \
         importing at {import_peak}",
        body.len()
    );
    // The count holds the state's bytes, decompressed, and the LZ4 frame
    // decoder's two 4 MiB block buffers every import of it pays too; never
    // the map.
    assert!(
        count_peak < (8 << 20) + 4 * body.len(),
        "counting held {count_peak} bytes for a {}-byte body",
        body.len()
    );
    assert!(count_peak < import_peak, "{count_peak} vs {import_peak}");
}

/// An update setting `frames.k` to a list of six nulls, with the list's
/// declared length rewritten in place to 2^28 - 1.
fn update_declaring_a_huge_list() -> Vec<u8> {
    let doc = LoroDoc::new();
    doc.set_peer_id(3).unwrap();
    doc.get_map("frames")
        .insert("k", LoroValue::List(vec![LoroValue::Null; 6].into()))
        .unwrap();
    doc.commit();
    let mut update = doc.export(ExportMode::all_updates()).unwrap();
    // The value as the value encoder writes it: the list kind, its length,
    // then six null kinds. The same number of bytes holds the lie.
    let honest = [7u8, 6, 0, 0, 0, 0, 0, 0];
    let lying = [7u8, 0xff, 0xff, 0xff, 0x7f, 0, 0, 0];
    let at = update
        .windows(honest.len())
        .position(|w| w == honest)
        .expect("the encoded list");
    update[at..at + honest.len()].copy_from_slice(&lying);
    reseal(&mut update);
    update
}

/// Rewrites a blob's checksum over its edited body, as a peer forging it
/// would: magic, then sixteen checksum bytes whose last four are the
/// body's xxh32.
fn reseal(blob: &mut [u8]) {
    let sum = xxhash_rust::xxh32::xxh32(&blob[20..], u32::from_le_bytes(*b"LORO"));
    blob[16..20].copy_from_slice(&sum.to_le_bytes());
}

#[test]
fn a_declared_list_length_is_refused_before_it_is_reserved() {
    let update = update_declaring_a_huge_list();
    let (imported, _, largest) = measure(|| LoroDoc::new().import(&update));
    let refused = imported.expect_err("2^28 values in a few bytes");
    assert!(
        !matches!(refused, loro::LoroError::DecodeChecksumMismatchError),
        "refused by its checksum, not its length"
    );
    assert!(largest < 1 << 20, "asked for {largest} bytes");
    let (counted, _, largest) = measure(|| LoroDoc::count_root_entries(&update, "frames"));
    assert!(counted.is_err());
    assert!(largest < 1 << 20, "asked for {largest} bytes");
}

/// A shallow snapshot of `frames` whose shallow root state holds the map's
/// entry as `entry`, resealed so only that entry is wrong.
fn shallow_snapshot_with_root_entry(entry: Vec<u8>) -> Vec<u8> {
    use loro::kv_store::mem_store::{MemKvConfig, MemKvStore};

    let doc = doc_with(9, ["a".to_string()]);
    let blob = doc
        .export(ExportMode::shallow_snapshot(&doc.oplog_frontiers()))
        .unwrap();
    let mut body = &blob[22..];
    let mut sections = Vec::new();
    for _ in 0..3 {
        let len = u32::from_le_bytes(body[..4].try_into().unwrap()) as usize;
        sections.push(body[4..4 + len].to_vec());
        body = &body[4 + len..];
    }
    let mut kv = MemKvStore::new(MemKvConfig::default());
    kv.import_all(sections[2].clone().into()).unwrap();
    let key = loro::ContainerID::new_root("frames", loro::ContainerType::Map).to_bytes();
    assert!(
        kv.get(&key).is_some(),
        "the root entry is in the shallow root"
    );
    kv.set(&key, entry.into());
    sections[2] = kv.export_all().to_vec();

    let mut out = blob[..22].to_vec();
    for section in sections {
        out.extend_from_slice(&(section.len() as u32).to_le_bytes());
        out.extend_from_slice(&section);
    }
    reseal(&mut out);
    out
}

#[test]
fn a_malformed_shallow_root_entry_is_refused_not_a_panic() {
    let map = loro::ContainerType::Map.to_u8();
    // A header cut off after its kind, a depth that never ends, and a
    // parent id that ends early.
    for entry in [vec![map], vec![map, 0x80], vec![map, 0, 1, 0]] {
        let blob = shallow_snapshot_with_root_entry(entry.clone());
        let imported = std::panic::catch_unwind(|| LoroDoc::new().import(&blob))
            .unwrap_or_else(|_| panic!("importing {entry:?} panicked"));
        assert!(imported.is_err(), "{entry:?} was accepted");
        assert!(LoroDoc::count_root_entries(&blob, "frames").is_err());
    }
}
