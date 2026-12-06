use loro_common::{Counter, Lamport, LoroError, LoroResult, PeerID, ID};
use once_cell::sync::OnceCell;
use rle::HasLength;
use serde_columnar::{
    AnyRleDecoder, AnyRleEncoder, BoolRleDecoder, BoolRleEncoder, DeltaOfDeltaEncoder,
};

use crate::{change::Change, encoding::value_register::ValueRegister, version::Frontiers};

use super::block_encode::ChangesBlockHeader;

pub(crate) fn encode_changes(
    block: &[Change],
    peer_register: &mut ValueRegister<PeerID>,
) -> (Vec<u8>, Vec<u8>) {
    let peer = block[0].peer();
    let mut timestamp_encoder = DeltaOfDeltaEncoder::new();
    let mut lamport_encoder = DeltaOfDeltaEncoder::new();
    let mut commit_msg_len_encoder = AnyRleEncoder::<u32>::new();
    let mut commit_msgs = String::new();
    let mut dep_self_encoder = BoolRleEncoder::new();
    let mut dep_len_encoder = AnyRleEncoder::<usize>::new();
    let mut encoded_deps = EncodedDeps {
        peer_idx: AnyRleEncoder::new(),
        counter: DeltaOfDeltaEncoder::new(),
    };
    // First Counter + Change Len
    let mut lengths_bytes = Vec::new();
    let mut counter = vec![];

    for (i, c) in block.iter().enumerate() {
        counter.push(c.id.counter);
        let is_last = i == block.len() - 1;
        if !is_last {
            leb128::write::unsigned(&mut lengths_bytes, c.atom_len() as u64).unwrap();
            lamport_encoder.append(c.lamport() as i64).unwrap();
        }
        timestamp_encoder.append(c.timestamp()).unwrap();
        if let Some(msg) = c.commit_msg.as_ref() {
            commit_msg_len_encoder.append(msg.len() as u32).unwrap();
            commit_msgs.push_str(msg);
        } else {
            commit_msg_len_encoder.append(0).unwrap();
        }

        let mut dep_on_self = false;
        for dep in c.deps().iter() {
            if dep.peer == peer {
                dep_on_self = true;
            } else {
                let peer_idx = peer_register.register(&dep.peer);
                encoded_deps.peer_idx.append(peer_idx as u32).unwrap();
                encoded_deps.counter.append(dep.counter as i64).unwrap();
            }
        }

        dep_self_encoder.append(dep_on_self).unwrap();
        dep_len_encoder
            .append(if dep_on_self {
                c.deps().len() - 1
            } else {
                c.deps().len()
            })
            .unwrap();
    }

    // TODO: capacity
    let mut ans = Vec::with_capacity(block.len() * 15);
    let _ = leb128::write::unsigned(&mut ans, peer_register.vec().len() as u64);
    ans.extend(peer_register.vec().iter().flat_map(|p| p.to_le_bytes()));
    ans.append(&mut lengths_bytes);
    ans.append(&mut dep_self_encoder.finish().unwrap());
    ans.append(&mut dep_len_encoder.finish().unwrap());
    ans.append(&mut encoded_deps.peer_idx.finish().unwrap());
    ans.append(&mut encoded_deps.counter.finish().unwrap());
    ans.append(&mut lamport_encoder.finish().unwrap());

    let mut t = timestamp_encoder.finish().unwrap();
    let mut cml = commit_msg_len_encoder.finish().unwrap();
    let mut cms = commit_msgs.into_bytes();
    let mut meta = Vec::with_capacity(t.len() + cml.len() + cms.len());
    meta.append(&mut t);
    meta.append(&mut cml);
    meta.append(&mut cms);

    (ans, meta)
}

pub(crate) fn decode_changes_header(
    mut bytes: &[u8],
    n_changes: usize,
    first_counter: Counter,
    counter_len: Counter,
    lamport_start: Lamport,
    lamport_len: Lamport,
) -> LoroResult<ChangesBlockHeader> {
    if n_changes == 0 {
        return Err(LoroError::DecodeError(
            "Decode block error: empty change block".into(),
        ));
    }

    let mut this_counter = first_counter;
    let peer_num = leb128::read::unsigned(&mut bytes)
        .map_err(|e| LoroError::DecodeError(format!("Decode block error {e}").into_boxed_str()))?
        as usize;
    let peers_bytes_len = peer_num
        .checked_mul(8)
        .ok_or_else(|| LoroError::DecodeError("Decode block error: peer length overflow".into()))?;
    if peer_num == 0 || bytes.len() < peers_bytes_len {
        return Err(LoroError::DecodeError(
            "Decode block error: invalid peer table".into(),
        ));
    }
    let mut peers = Vec::with_capacity(peer_num);
    for i in 0..peer_num {
        let start = 8 * i;
        let peer_id = PeerID::from_le_bytes(
            bytes[start..start + 8]
                .try_into()
                .expect("peer byte range should be checked"),
        );
        peers.push(peer_id);
    }
    let mut bytes = &bytes[peers_bytes_len..];
    // Every change but the last spends at least one byte on its length
    // below, so a count the bytes cannot hold is refused before anything is
    // reserved for it.
    if n_changes - 1 > bytes.len() {
        return Err(LoroError::DecodeError(
            "Decode block error: more changes than bytes".into(),
        ));
    }

    // ┌───────────────────┬──────────────────────────────────────────┐    │
    // │ LEB First Counter │         N LEB128 Change AtomLen          │◁───┼─────  Important metadata
    // └───────────────────┴──────────────────────────────────────────┘    │

    let mut lengths = Vec::with_capacity(n_changes);
    for _ in 0..n_changes - 1 {
        lengths.push(leb128::read::unsigned(&mut bytes).map_err(|e| {
            LoroError::DecodeError(format!("Decode block error {e}").into_boxed_str())
        })? as Counter);
    }
    let known_len = lengths.iter().try_fold(0i32, |acc, len| {
        acc.checked_add(*len).ok_or_else(|| {
            LoroError::DecodeError("Decode block error: counter length overflow".into())
        })
    })?;
    lengths.push(counter_len.checked_sub(known_len).ok_or_else(|| {
        LoroError::DecodeError("Decode block error: invalid counter length".into())
    })?);

    // ┌───────────────────┬────────────────────────┬─────────────────┐    │
    // │N DepOnSelf BoolRle│ N Delta Rle Deps Lens  │    N Dep IDs    │◁───┘
    // └───────────────────┴────────────────────────┴─────────────────┘

    let dep_self_decoder = BoolRleDecoder::new(bytes);
    let (dep_self, bytes) = dep_self_decoder
        .take_n_finalize(n_changes)
        .map_err(|_| LoroError::DecodeError("Decode block error: invalid deps".into()))?;
    let dep_len_decoder = AnyRleDecoder::<usize>::new(bytes);
    let (deps_len, bytes) = dep_len_decoder
        .take_n_finalize(n_changes)
        .map_err(|_| LoroError::DecodeError("Decode block error: invalid deps".into()))?;
    // A change depends on at most one change of each peer, and every
    // dependency's counter spends at least one bit of what is left.
    let other_dep_num = deps_len.iter().try_fold(0usize, |acc, len| {
        if *len > peer_num {
            return None;
        }
        acc.checked_add(*len)
    });
    let other_dep_num = match other_dep_num {
        Some(n) if n <= bytes.len().saturating_mul(8).saturating_add(1) => n,
        _ => {
            return Err(LoroError::DecodeError(
                "Decode block error: more dependencies than bytes".into(),
            ))
        }
    };
    let dep_peer_decoder = AnyRleDecoder::<usize>::new(bytes);
    let (dep_peers, bytes) = dep_peer_decoder
        .take_n_finalize(other_dep_num)
        .map_err(|_| LoroError::DecodeError("Decode block error: invalid deps".into()))?;
    let mut deps_peers_iter = dep_peers.into_iter();
    let (dep_counters, bytes) = super::delta_of_delta::take_n::<u32>(bytes, other_dep_num)?;
    let mut deps_counters_iter = dep_counters.into_iter();
    let mut deps = Vec::with_capacity(n_changes);
    for i in 0..n_changes {
        let mut f = Frontiers::default();
        if dep_self[i] {
            let dep_counter = this_counter.checked_sub(1).ok_or_else(|| {
                LoroError::DecodeError("Decode block error: invalid self dependency".into())
            })?;
            f.push(ID::new(peers[0], dep_counter))
        }

        let len = deps_len[i];
        for _ in 0..len {
            let peer_idx = deps_peers_iter
                .next()
                .ok_or_else(|| LoroError::DecodeError("Decode block error: invalid deps".into()))?;
            let peer = peers.get(peer_idx).copied().ok_or_else(|| {
                LoroError::DecodeError("Decode block error: invalid peer index".into())
            })?;
            let counter = deps_counters_iter
                .next()
                .ok_or_else(|| LoroError::DecodeError("Decode block error: invalid deps".into()))?
                as Counter;
            f.push(ID::new(peer, counter));
        }

        deps.push(f);
        this_counter = this_counter
            .checked_add(lengths[i])
            .ok_or_else(|| LoroError::DecodeError("Decode block error: counter overflow".into()))?;
    }
    let mut counters = Vec::with_capacity(n_changes);
    let mut last = first_counter;
    for len in lengths.iter() {
        counters.push(last);
        last = last
            .checked_add(*len)
            .ok_or_else(|| LoroError::DecodeError("Decode block error: counter overflow".into()))?;
    }

    let (mut lamports, rest) =
        super::delta_of_delta::take_n::<Lamport>(bytes, n_changes.saturating_sub(1))?;
    // the last lamport
    let last_len = *lengths.last().unwrap_or(&0) as u32;
    let last_lamport = lamport_start
        .checked_add(lamport_len)
        .and_then(|end| end.checked_sub(last_len))
        .ok_or_else(|| LoroError::DecodeError("Decode block error: invalid lamport".into()))?;
    lamports.push(last_lamport as Lamport);

    // we need counter range, so encode
    counters.push(
        first_counter
            .checked_add(counter_len)
            .ok_or_else(|| LoroError::DecodeError("Decode block error: counter overflow".into()))?,
    );
    debug_assert!(rest.is_empty());

    Ok(ChangesBlockHeader {
        peer: peers[0],
        counter: first_counter,
        n_changes,
        peers,
        counters,
        deps_groups: deps,
        lamports,
        keys: OnceCell::new(),
        cids: OnceCell::new(),
    })
}

struct EncodedDeps {
    peer_idx: AnyRleEncoder<u32>,
    counter: DeltaOfDeltaEncoder,
}

#[cfg(test)]
mod test {
    use super::*;

    fn one_peer() -> Vec<u8> {
        let mut bytes = vec![1];
        bytes.extend_from_slice(&7u64.to_le_bytes());
        bytes
    }

    #[test]
    fn a_change_count_the_bytes_cannot_hold_is_refused() {
        let err = decode_changes_header(&one_peer(), u32::MAX as usize, 0, 1, 0, 1)
            .expect_err("four billion changes in nine bytes");
        assert!(err.to_string().contains("more changes than bytes"), "{err}");
    }

    /// A three-change block of one peer with no dependencies, up to its
    /// lamport column.
    fn up_to_lamports() -> Vec<u8> {
        let mut bytes = one_peer();
        bytes.extend([1, 1]);
        let mut dep_self = BoolRleEncoder::new();
        let mut dep_len = AnyRleEncoder::<usize>::new();
        for _ in 0..3 {
            dep_self.append(false).unwrap();
            dep_len.append(0).unwrap();
        }
        bytes.extend(dep_self.finish().unwrap());
        bytes.extend(dep_len.finish().unwrap());
        bytes.extend(AnyRleEncoder::<usize>::new().finish().unwrap());
        bytes.extend(DeltaOfDeltaEncoder::new().finish().unwrap());
        bytes
    }

    #[test]
    fn a_lamport_field_cut_short_is_refused() {
        let mut lamports = DeltaOfDeltaEncoder::new();
        lamports.append(0).unwrap();
        lamports.append(1).unwrap();
        let mut whole = up_to_lamports();
        whole.extend(lamports.finish().unwrap());
        let header = decode_changes_header(&whole, 3, 0, 3, 0, 3).unwrap();
        assert_eq!(header.lamports, [0, 1, 2]);

        // A delta of delta's flag with none of its value behind it.
        let mut cut = up_to_lamports();
        cut.extend([1, 0, 1, 0b1000_0000]);
        let err = decode_changes_header(&cut, 3, 0, 3, 0, 3)
            .expect_err("a lamport with its bits cut off");
        assert!(err.to_string().contains("ends before its value"), "{err}");
    }

    #[test]
    fn a_dependency_counter_cut_short_is_refused() {
        let mut bytes = one_peer();
        bytes.extend([1, 1]);
        let mut dep_self = BoolRleEncoder::new();
        let mut dep_len = AnyRleEncoder::<usize>::new();
        let mut dep_peer = AnyRleEncoder::<usize>::new();
        for _ in 0..3 {
            dep_self.append(false).unwrap();
            dep_len.append(1).unwrap();
            dep_peer.append(0).unwrap();
        }
        bytes.extend(dep_self.finish().unwrap());
        bytes.extend(dep_len.finish().unwrap());
        bytes.extend(dep_peer.finish().unwrap());
        bytes.extend([1, 0, 2, 0b1100_0000]);
        let err = decode_changes_header(&bytes, 3, 0, 3, 0, 3)
            .expect_err("a dependency counter with its bits cut off");
        assert!(err.to_string().contains("ends before its value"), "{err}");
    }

    #[test]
    fn a_dependency_count_the_bytes_cannot_hold_is_refused() {
        let mut bytes = one_peer();
        let mut dep_self = BoolRleEncoder::new();
        dep_self.append(false).unwrap();
        bytes.extend(dep_self.finish().unwrap());
        for declared in [1usize << 40, 1] {
            let mut deps = bytes.clone();
            let mut dep_len = AnyRleEncoder::<usize>::new();
            dep_len.append(declared).unwrap();
            deps.extend(dep_len.finish().unwrap());
            let err = decode_changes_header(&deps, 1, 0, 1, 0, 1)
                .expect_err("dependencies with no bytes behind them");
            assert!(
                err.to_string().contains("more dependencies than bytes")
                    || err.to_string().contains("invalid deps"),
                "{declared}: {err}"
            );
        }
    }
}
