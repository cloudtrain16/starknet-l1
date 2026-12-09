use proptest::prelude::*;

use super::*;
use crate::hash::TxHash;
use crate::merkle::tx_list_root;
use crate::producer::BlockContent;
use crate::storage::ChainTip;
use crate::units::{Height, Target, Work};

/// A shared template on one parent whose only transaction is `[tx_byte; 32]`.
fn template(tx_byte: u8) -> Arc<SharedTemplate> {
    let parent = ChainTip {
        hash: BlockHash::from([1; 32]),
        height: Height(41),
        total_work: Work(100),
    };
    let tx_ids = vec![TxHash::from([tx_byte; 32])];
    let content = BlockContent {
        gas: 30,
        tx_list_commitment: tx_list_root(&tx_ids),
        priority_fees: Some(60),
    };
    Arc::new(SharedTemplate::new(parent, 7, Target(99), tx_ids, content))
}

fn address(byte: u8) -> Address {
    Address::from([byte; 32])
}

/// The candidate of `template(1)` for `address(address_byte)` stamped `timestamp`.
fn candidate(address_byte: u8, timestamp: u64) -> Candidate {
    Candidate::new(template(1), address(address_byte), timestamp)
}

fn book(max_candidates: usize) -> CandidateBook {
    CandidateBook::new(CandidateCap::new(max_candidates).expect("the tests' caps are not zero"))
}

#[test]
fn a_candidate_is_its_templates_header_for_the_address_and_time_with_its_hash() {
    let shared = template(1);
    let made = Candidate::new(Arc::clone(&shared), address(5), 1_700_000_123);
    let header = shared.header(address(5), 1_700_000_123);
    assert_eq!(*made.header(), header);
    assert_eq!(made.block_hash(), header.hash());
    assert_eq!(made.reward_address(), address(5));
    assert!(Arc::ptr_eq(made.template(), &shared));
}

#[test]
fn a_cap_is_at_least_one() {
    assert_eq!(CandidateCap::new(0), Err(ZeroCandidateCap));
    assert_eq!(CandidateCap::new(1).map(CandidateCap::get), Ok(1));
    assert_eq!(
        CandidateCap::new(usize::MAX).map(CandidateCap::get),
        Ok(usize::MAX)
    );
    assert_eq!(CandidateCap::DEFAULT.get(), 1_000);
    assert_eq!(
        ZeroCandidateCap.to_string(),
        "the cap on remembered candidates must be at least one"
    );
}

#[test]
fn a_candidate_is_found_by_its_hash_and_no_other() {
    let mut book = book(8);
    assert_eq!(book.cap().get(), 8);
    assert!(book.is_empty());
    let (first, second) = (candidate(5, 10), candidate(6, 10));
    assert_eq!(book.insert(first.clone()), Insertion { forgotten: None });
    assert_eq!(book.insert(second.clone()), Insertion { forgotten: None });
    assert_eq!(book.len(), 2);
    assert_eq!(book.get(first.block_hash()), Some(&first));
    assert_eq!(book.get(second.block_hash()), Some(&second));
    // A candidate that was made and never inserted, and a hash that is no candidate's.
    assert_eq!(book.get(candidate(7, 10).block_hash()), None);
    assert_eq!(book.get(BlockHash::from([0; 32])), None);
}

#[test]
fn the_latest_of_an_address_is_the_last_inserted_for_it() {
    let mut book = book(8);
    assert_eq!(book.latest_of(address(5)), None);
    let (older, newer, other) = (candidate(5, 10), candidate(5, 20), candidate(6, 10));
    let _ = book.insert(older.clone());
    assert_eq!(book.latest_of(address(5)), Some(&older));
    let _ = book.insert(other.clone());
    let _ = book.insert(newer.clone());
    assert_eq!(book.latest_of(address(5)), Some(&newer));
    assert_eq!(book.latest_of(address(6)), Some(&other));
    assert_eq!(book.latest_of(address(7)), None);
    // The older candidate of the address is still held: a late proof may come for it.
    assert_eq!(book.get(older.block_hash()), Some(&older));
    assert_eq!(book.len(), 3);
}

#[test]
fn a_candidate_of_another_template_is_another_candidate_of_the_address() {
    let mut book = book(8);
    let first = Candidate::new(template(1), address(5), 10);
    let second = Candidate::new(template(2), address(5), 10);
    let _ = book.insert(first.clone());
    let _ = book.insert(second.clone());
    assert_eq!(book.len(), 2);
    assert_eq!(book.latest_of(address(5)), Some(&second));
    assert_eq!(book.get(first.block_hash()), Some(&first));
}

#[test]
fn a_full_book_forgets_exactly_its_oldest_candidate_and_says_so() {
    let mut book = book(3);
    let candidates = [
        candidate(5, 10),
        candidate(6, 10),
        candidate(5, 20),
        candidate(7, 10),
    ];
    // Up to the cap, the last insert included, nothing is forgotten.
    for inserted in &candidates[..3] {
        assert_eq!(book.insert(inserted.clone()), Insertion { forgotten: None });
    }
    assert_eq!(book.len(), 3);
    for held in &candidates[..3] {
        assert_eq!(book.get(held.block_hash()), Some(held));
    }
    // The first past the cap forgets the oldest, and only it.
    assert_eq!(
        book.insert(candidates[3].clone()),
        Insertion {
            forgotten: Some(candidates[0].block_hash())
        }
    );
    assert_eq!(book.len(), 3);
    assert_eq!(book.get(candidates[0].block_hash()), None);
    for held in &candidates[1..] {
        assert_eq!(book.get(held.block_hash()), Some(held));
    }
    // The forgotten one was not the latest of its address, which keeps its latest.
    assert_eq!(book.latest_of(address(5)), Some(&candidates[2]));
    assert_eq!(book.latest_of(address(7)), Some(&candidates[3]));
}

#[test]
fn an_address_whose_latest_candidate_is_forgotten_has_none() {
    let mut book = book(2);
    let (first, second, third) = (candidate(5, 10), candidate(6, 10), candidate(7, 10));
    let _ = book.insert(first.clone());
    let _ = book.insert(second.clone());
    assert_eq!(
        book.insert(third.clone()),
        Insertion {
            forgotten: Some(first.block_hash())
        }
    );
    assert_eq!(book.latest_of(address(5)), None);
    assert_eq!(book.latest_of(address(6)), Some(&second));
    assert_eq!(book.latest_of(address(7)), Some(&third));
}

#[test]
fn a_book_of_one_holds_the_last_candidate_inserted() {
    let mut book = book(1);
    let (first, second) = (candidate(5, 10), candidate(5, 20));
    assert_eq!(book.insert(first.clone()), Insertion { forgotten: None });
    assert_eq!(
        book.insert(second.clone()),
        Insertion {
            forgotten: Some(first.block_hash())
        }
    );
    assert_eq!(book.len(), 1);
    assert_eq!(book.get(first.block_hash()), None);
    assert_eq!(book.latest_of(address(5)), Some(&second));
}

#[test]
fn a_candidate_inserted_again_keeps_its_age_and_is_the_latest_of_its_address() {
    let mut book = book(2);
    let (older, newer, other) = (candidate(5, 10), candidate(5, 20), candidate(6, 10));
    let _ = book.insert(older.clone());
    let _ = book.insert(newer.clone());
    // Held already, in a full book: nothing is forgotten, and it is the latest again.
    assert_eq!(book.insert(older.clone()), Insertion { forgotten: None });
    assert_eq!(book.len(), 2);
    assert_eq!(book.latest_of(address(5)), Some(&older));
    // It is still the oldest, so the next insert forgets it.
    assert_eq!(
        book.insert(other),
        Insertion {
            forgotten: Some(older.block_hash())
        }
    );
    assert_eq!(book.latest_of(address(5)), None);
    assert_eq!(book.get(newer.block_hash()), Some(&newer));
}

#[test]
fn clearing_forgets_every_candidate_and_every_latest() {
    let mut book = book(2);
    let (first, second) = (candidate(5, 10), candidate(6, 10));
    let _ = book.insert(first.clone());
    let _ = book.insert(second.clone());
    book.clear();
    assert!(book.is_empty());
    assert_eq!(book.len(), 0);
    assert_eq!(book.get(first.block_hash()), None);
    assert_eq!(book.get(second.block_hash()), None);
    assert_eq!(book.latest_of(address(5)), None);
    assert_eq!(book.latest_of(address(6)), None);
    // The cleared book fills to its cap again before it forgets anything.
    assert_eq!(book.insert(first.clone()), Insertion { forgotten: None });
    assert_eq!(book.insert(second), Insertion { forgotten: None });
    assert_eq!(
        book.insert(candidate(7, 10)),
        Insertion {
            forgotten: Some(first.block_hash())
        }
    );
}

/// One step of a book's life.
#[derive(Clone, Debug)]
enum Step {
    /// Insert the candidate of `template(tx_byte)` for `address(address_byte)` at `timestamp`.
    Insert {
        tx_byte: u8,
        address_byte: u8,
        timestamp: u64,
    },
    Clear,
}

fn step() -> impl Strategy<Value = Step> {
    // Few values of each, so that candidates repeat and addresses share candidates' ages.
    prop_oneof![
        12 => (1u8..3, 1u8..5, 0u64..4).prop_map(|(tx_byte, address_byte, timestamp)| {
            Step::Insert { tx_byte, address_byte, timestamp }
        }),
        1 => Just(Step::Clear),
    ]
}

proptest! {
    /// Whatever is inserted and cleared, the book holds at most its cap, the latest candidate
    /// it reports for an address is one it finds by hash, and what it holds, forgets and
    /// reports as latest is what a list of the candidates in insertion order says.
    #[test]
    fn a_book_stays_within_its_cap_and_finds_every_latest_candidate_by_hash(
        max_candidates in 1usize..7,
        steps in proptest::collection::vec(step(), 0..60),
    ) {
        let mut book = book(max_candidates);
        // The model: the held candidates, oldest first, and the last inserted per address.
        let mut held: Vec<Candidate> = Vec::new();
        let mut last_inserted: HashMap<Address, Candidate> = HashMap::new();
        for step in steps {
            match step {
                Step::Insert { tx_byte, address_byte, timestamp } => {
                    let inserted =
                        Candidate::new(template(tx_byte), address(address_byte), timestamp);
                    let mut expected_forgotten = None;
                    if !held.contains(&inserted) {
                        if held.len() == max_candidates {
                            expected_forgotten = Some(held.remove(0).block_hash());
                        }
                        held.push(inserted.clone());
                    }
                    last_inserted.insert(inserted.reward_address(), inserted.clone());
                    prop_assert_eq!(
                        book.insert(inserted),
                        Insertion { forgotten: expected_forgotten }
                    );
                }
                Step::Clear => {
                    held.clear();
                    last_inserted.clear();
                    book.clear();
                }
            }
            prop_assert!(book.len() <= max_candidates);
            prop_assert_eq!(book.len(), held.len());
            for candidate in &held {
                prop_assert_eq!(book.get(candidate.block_hash()), Some(candidate));
            }
            for address_byte in 1u8..5 {
                let latest = book.latest_of(address(address_byte));
                if let Some(latest) = latest {
                    prop_assert_eq!(latest.reward_address(), address(address_byte));
                    prop_assert_eq!(book.get(latest.block_hash()), Some(latest));
                }
                // The last inserted for the address, unless the book forgot it since.
                let expected = last_inserted
                    .get(&address(address_byte))
                    .filter(|candidate| held.contains(candidate));
                prop_assert_eq!(latest, expected);
            }
        }
    }
}
