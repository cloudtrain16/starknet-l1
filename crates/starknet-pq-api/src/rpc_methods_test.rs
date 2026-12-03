use starknet_pq_p2p::hash::{BlockHash, Digest, TxHash};
use starknet_pq_p2p::storage::AccountRecord;
use starknet_pq_p2p::transaction::{Amount, Nonce};
use starknet_pq_p2p::units::{Height, Work};

use super::*;

/// The sender's account in the turn that refused a transaction: nonce 7, and a transaction
/// in the pool.
fn sender_account() -> AccountAtTip {
    AccountAtTip {
        tip: ChainTip {
            hash: BlockHash(Digest([1; 32])),
            height: Height(9),
            total_work: Work(10),
        },
        record: AccountRecord {
            balance: Amount(5),
            nonce: Nonce(7),
            ..AccountRecord::default()
        },
        pool_tx: Some(TxHash(Digest([2; 32]))),
    }
}

#[test]
fn a_refusal_carries_the_nonce_and_the_pool_transaction_of_the_turn_that_refused() {
    let account = sender_account();
    assert_eq!(
        refusal_error(Refusal::Expired, &account),
        ApiError::NonceExpired { expected_nonce: 7 }
    );
    assert_eq!(
        refusal_error(Refusal::NonceAhead, &account),
        ApiError::NonceAhead { expected_nonce: 7 }
    );
    assert_eq!(
        refusal_error(Refusal::MarginNotMet, &account),
        ApiError::MarginNotMet {
            pool_tx: Some(TxHash(Digest([2; 32])))
        }
    );
}

#[test]
fn every_other_refusal_maps_to_its_own_error() {
    let account = sender_account();
    for (refusal, error) in [
        (Refusal::GasAboveMax, ApiError::GasAboveMax),
        (Refusal::BalanceNotCovered, ApiError::BalanceNotCovered),
        (Refusal::PoolFull, ApiError::PoolFull),
        (Refusal::WaitingFull, ApiError::WaitingFull),
        (Refusal::UnverifiedAuthorization, ApiError::InvalidSignature),
    ] {
        assert_eq!(refusal_error(refusal, &account), error, "{refusal:?}");
    }
}

#[test]
fn a_read_pinned_to_another_block_than_the_tip_fails_and_names_the_tip() {
    let tip = sender_account().tip;
    let pinned = |digest| Some(DigestParam(Digest(digest)));
    assert_eq!(check_pinned(None, tip), Ok(()));
    assert_eq!(check_pinned(pinned([1; 32]), tip), Ok(()));
    assert_eq!(
        check_pinned(pinned([3; 32]), tip),
        Err(ApiError::TipMoved { tip: tip.into() })
    );
}
