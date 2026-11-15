use std::collections::HashMap;

use starknet_pq_p2p::hash::Digest;
use starknet_pq_p2p::storage::BlockStatus;
use starknet_pq_p2p::units::{Target, Work};

use super::*;

/// Headers by hash, as the producer would serve them.
struct Headers(HashMap<BlockHash, StoredHeader>);

impl Headers {
    fn genesis() -> (Self, BlockHeader) {
        let genesis = BlockHeader {
            parent_hash: BlockHash::default(),
            tx_list_commitment: Digest::default(),
            gas: 0,
            base_price: 1,
            reward_address: Address::default(),
            timestamp: 1,
            difficulty_target: Target::EASIEST,
            nonce: 0,
        };
        let mut headers = HashMap::new();
        headers.insert(
            genesis.hash(),
            StoredHeader {
                header: genesis,
                height: Height::GENESIS,
                total_work: Work::ZERO,
                status: BlockStatus::Stored,
            },
        );
        (Self(headers), genesis)
    }

    /// Adds a child of `parent` rewarded to producer `producer` with `gas`, returning its hash.
    fn add(&mut self, parent: BlockHash, producer: u8, gas: u64) -> BlockHash {
        let parent_stored = self.0[&parent];
        let header = BlockHeader {
            parent_hash: parent,
            reward_address: Address::from([producer; 32]),
            gas,
            // Distinct siblings need distinct nonces.
            nonce: u64::from(producer),
            ..parent_stored.header
        };
        let hash = header.hash();
        self.0.insert(
            hash,
            StoredHeader {
                header,
                height: parent_stored.height.plus(1),
                total_work: parent_stored.total_work.plus(Work(1)),
                status: BlockStatus::Stored,
            },
        );
        hash
    }

    fn tip(&self, hash: BlockHash) -> ChainTip {
        let stored = self.0[&hash];
        ChainTip {
            hash,
            height: stored.height,
            total_work: stored.total_work,
        }
    }

    async fn lookup(&self, hash: BlockHash) -> Option<StoredHeader> {
        self.0.get(&hash).copied()
    }
}

#[tokio::test]
async fn extensions_add_without_dropping_and_a_reorg_counts_its_depth() {
    let (mut headers, genesis) = Headers::genesis();
    let mut watch = ChainWatch::new(&genesis);
    assert_eq!(watch.height(), Height::GENESIS);
    assert_eq!(watch.tip().hash, genesis.hash());

    let a1 = headers.add(genesis.hash(), 1, 0);
    let a2 = headers.add(a1, 1, 10);
    let switch = watch
        .tip_changed(headers.tip(a2), |hash| headers.lookup(hash))
        .await
        .unwrap();
    assert_eq!(
        switch,
        TipSwitch {
            height: Height(2),
            dropped: 0,
            added: 2,
        }
    );
    assert_eq!(watch.tip().hash, a2);
    assert_eq!(watch.blocks_by(Address::from([1; 32])), 2);
    assert_eq!(watch.blocks_with_txs(), 1);
    assert_eq!(watch.gas_used(), 10);
    assert_eq!(watch.num_reorgs(), 0);

    // A heavier side chain from a1 replaces a2.
    let b2 = headers.add(a1, 2, 0);
    let b3 = headers.add(b2, 2, 7);
    let switch = watch
        .tip_changed(headers.tip(b3), |hash| headers.lookup(hash))
        .await
        .unwrap();
    assert_eq!(
        switch,
        TipSwitch {
            height: Height(3),
            dropped: 1,
            added: 2,
        }
    );
    assert_eq!(watch.tip().hash, b3);
    assert_eq!(watch.blocks_by(Address::from([1; 32])), 1);
    assert_eq!(watch.blocks_by(Address::from([2; 32])), 2);
    assert_eq!(watch.blocks_with_txs(), 1);
    assert_eq!(watch.gas_used(), 7);
    assert_eq!(watch.num_reorgs(), 1);
    assert_eq!(watch.max_reorg_depth(), 1);
    assert_eq!(watch.blocks_dropped(), 1);

    // Back to genesis's other child, two deep.
    let c1 = headers.add(genesis.hash(), 3, 0);
    let switch = watch
        .tip_changed(headers.tip(c1), |hash| headers.lookup(hash))
        .await
        .unwrap();
    assert_eq!(
        switch,
        TipSwitch {
            height: Height(1),
            dropped: 3,
            added: 1,
        }
    );
    assert_eq!(watch.num_reorgs(), 2);
    assert_eq!(watch.max_reorg_depth(), 3);
    assert_eq!(watch.blocks_dropped(), 4);
    assert_eq!(watch.blocks_by(Address::from([2; 32])), 0);

    // The same tip again changes nothing.
    let switch = watch
        .tip_changed(headers.tip(c1), |hash| headers.lookup(hash))
        .await
        .unwrap();
    assert_eq!(
        switch,
        TipSwitch {
            height: Height(1),
            dropped: 0,
            added: 0,
        }
    );
}

#[tokio::test]
async fn a_missing_header_and_a_foreign_genesis_are_errors() {
    let (headers, genesis) = Headers::genesis();
    let mut watch = ChainWatch::new(&genesis);
    let unknown = BlockHash(Digest([8; 32]));
    let unknown_tip = ChainTip {
        hash: unknown,
        height: Height(1),
        total_work: Work(1),
    };
    assert_eq!(
        watch
            .tip_changed(unknown_tip, |hash| headers.lookup(hash))
            .await,
        Err(ChainWatchError::MissingHeader(unknown))
    );

    let (mut other_headers, other_genesis) = {
        let (mut other_headers, mut other_genesis) = Headers::genesis();
        other_genesis.timestamp = 2;
        other_headers.0.clear();
        other_headers.0.insert(
            other_genesis.hash(),
            StoredHeader {
                header: other_genesis,
                height: Height::GENESIS,
                total_work: Work::ZERO,
                status: BlockStatus::Stored,
            },
        );
        (other_headers, other_genesis)
    };
    let foreign = other_headers.add(other_genesis.hash(), 1, 0);
    assert_eq!(
        watch
            .tip_changed(other_headers.tip(foreign), |hash| other_headers
                .lookup(hash))
            .await,
        Err(ChainWatchError::ForeignGenesis(other_genesis.hash()))
    );
    // Nothing was applied.
    assert_eq!(watch.height(), Height::GENESIS);
}

#[tokio::test]
async fn a_watch_started_on_a_stored_chain_reports_it_and_continues_from_its_tip() {
    let (mut headers, genesis) = Headers::genesis();
    let a1 = headers.add(genesis.hash(), 1, 0);
    let a2 = headers.add(a1, 2, 10);
    let block = |hash: BlockHash| {
        let header = headers.0[&hash].header;
        ChainBlock {
            hash,
            reward_address: header.reward_address,
            gas: header.gas,
        }
    };
    let mut watch = ChainWatch::from_main_chain(vec![block(genesis.hash()), block(a1), block(a2)]);
    assert_eq!(watch.height(), Height(2));
    assert_eq!(watch.tip().hash, a2);
    assert_eq!(watch.blocks_by(Address::from([2; 32])), 1);
    assert_eq!(watch.blocks_with_txs(), 1);

    // The tip it started on changes nothing; the next block adds one.
    let same = watch
        .tip_changed(headers.tip(a2), |hash| headers.lookup(hash))
        .await
        .unwrap();
    assert_eq!((same.dropped, same.added), (0, 0));
    let a3 = headers.add(a2, 1, 0);
    let next = watch
        .tip_changed(headers.tip(a3), |hash| headers.lookup(hash))
        .await
        .unwrap();
    assert_eq!((next.height, next.dropped, next.added), (Height(3), 0, 1));
}
