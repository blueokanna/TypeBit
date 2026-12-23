//! In-flight wire requests. A block owns its length and the issue time of
//! each peer request. The single-peer case fits in the tree entry.

use crate::platform::ConnId;
use alloc::collections::btree_map::{BTreeMap, Entry};
use alloc::vec::Vec;
use core::ops::RangeInclusive;

pub(super) type Block = (u32, u16);

#[derive(Clone, Copy)]
struct Owner {
    conn: ConnId,
    issued_at: u64,
}

enum Owners {
    Single(Owner),
    Endgame(Vec<Owner>),
}

pub(super) struct BlockRequest {
    pub(super) length: u32,
    owners: Owners,
}

impl BlockRequest {
    fn owners(&self) -> &[Owner] {
        match &self.owners {
            Owners::Single(owner) => core::slice::from_ref(owner),
            Owners::Endgame(owners) => owners,
        }
    }

    pub(super) fn contains(&self, conn: ConnId) -> bool {
        self.owners().iter().any(|owner| owner.conn == conn)
    }

    pub(super) fn into_peers(self) -> impl Iterator<Item = ConnId> {
        let (single, endgame) = match self.owners {
            Owners::Single(owner) => (Some(owner), Vec::new()),
            Owners::Endgame(owners) => (None, owners),
        };
        single.into_iter().chain(endgame).map(|owner| owner.conn)
    }

    /// `Some(true)` means the block has no owners after removing the request.
    fn remove(&mut self, conn: ConnId) -> Option<bool> {
        match &mut self.owners {
            Owners::Single(owner) => (owner.conn == conn).then_some(true),
            Owners::Endgame(owners) => {
                let i = owners.iter().position(|owner| owner.conn == conn)?;
                owners.swap_remove(i);
                if let [owner] = owners.as_slice() {
                    self.owners = Owners::Single(*owner);
                }
                Some(false)
            }
        }
    }
}

#[derive(Default)]
pub(super) struct BlockRequests {
    blocks: BTreeMap<Block, BlockRequest>,
    // Removals may leave a stale lower bound. Recompute it only when a
    // timeout sweep could expire something.
    oldest: Option<u64>,
}

impl BlockRequests {
    pub(super) fn insert(&mut self, block: Block, conn: ConnId, length: u32, now: u64) {
        let owner = Owner {
            conn,
            issued_at: now,
        };
        match self.blocks.entry(block) {
            Entry::Vacant(entry) => {
                entry.insert(BlockRequest {
                    length,
                    owners: Owners::Single(owner),
                });
            }
            Entry::Occupied(mut entry) => {
                let owners = &mut entry.get_mut().owners;
                match owners {
                    Owners::Single(first) => *owners = Owners::Endgame(vec![*first, owner]),
                    Owners::Endgame(owners) => owners.push(owner),
                }
            }
        }
        self.oldest = Some(self.oldest.map_or(now, |oldest| oldest.min(now)));
    }

    pub(super) fn get(&self, block: Block) -> Option<&BlockRequest> {
        self.blocks.get(&block)
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = &Block> {
        self.blocks.keys()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&Block, &BlockRequest)> {
        self.blocks.iter()
    }

    pub(super) fn range(
        &self,
        range: RangeInclusive<Block>,
    ) -> impl Iterator<Item = (&Block, &BlockRequest)> {
        self.blocks.range(range)
    }

    pub(super) fn remove_block(&mut self, block: Block) -> Option<BlockRequest> {
        let request = self.blocks.remove(&block)?;
        self.reset_if_empty();
        Some(request)
    }

    pub(super) fn remove_peer_request(
        &mut self,
        block: Block,
        conn: ConnId,
    ) -> Option<(u32, bool)> {
        let Entry::Occupied(mut entry) = self.blocks.entry(block) else {
            return None;
        };
        let request = entry.get_mut();
        let empty = request.remove(conn)?;
        let length = request.length;
        if empty {
            entry.remove();
            self.reset_if_empty();
        }
        Some((length, empty))
    }

    pub(super) fn remove_peer(&mut self, conn: ConnId, mut released: impl FnMut(Block, bool)) {
        self.blocks.retain(|&block, request| {
            let Some(empty) = request.remove(conn) else {
                return true;
            };
            released(block, empty);
            !empty
        });
        self.reset_if_empty();
    }

    pub(super) fn clear(&mut self) -> usize {
        self.oldest = None;
        core::mem::take(&mut self.blocks)
            .into_values()
            .map(|request| request.owners().len())
            .sum()
    }

    pub(super) fn expired(&mut self, now: u64, timeout: u64) -> Vec<(Block, ConnId)> {
        let mut expired = Vec::new();
        if self
            .oldest
            .is_some_and(|oldest| now.saturating_sub(oldest) >= timeout)
        {
            self.oldest = None;
            for (&block, request) in &self.blocks {
                for owner in request.owners() {
                    if now.saturating_sub(owner.issued_at) >= timeout {
                        expired.push((block, owner.conn));
                    } else {
                        self.oldest = Some(
                            self.oldest
                                .map_or(owner.issued_at, |oldest| oldest.min(owner.issued_at)),
                        );
                    }
                }
            }
        }
        expired
    }

    fn reset_if_empty(&mut self) {
        if self.blocks.is_empty() {
            self.oldest = None;
        }
    }
}
