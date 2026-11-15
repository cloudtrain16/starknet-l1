use starknet_pq_p2p::node::Refusal;

use super::*;

#[test]
fn a_transaction_the_node_holds_stays_the_accounts_live_transaction() {
    for held in [
        SubmitOutcome::Placed(Placement::Pool),
        SubmitOutcome::Placed(Placement::Waiting),
        SubmitOutcome::AlreadyIncluded,
    ] {
        assert!(node_holds(held), "{held:?}");
    }
    for dropped in [
        SubmitOutcome::Placed(Placement::Refused(Refusal::BalanceNotCovered)),
        SubmitOutcome::Placed(Placement::Refused(Refusal::GasAboveMax)),
        SubmitOutcome::InvalidSignature,
        SubmitOutcome::NeverIncludable,
    ] {
        assert!(!node_holds(dropped), "{dropped:?}");
    }
}

#[test]
fn accounts_are_dealt_out_over_the_connected_peers() {
    let addr = |port: u16| SocketAddr::from(([10, 0, 0, 1], port));
    let peers = [
        (PeerId(7), addr(1)),
        (PeerId(3), addr(2)),
        (PeerId(9), addr(3)),
    ];
    let dealt: Vec<_> = (0..5).map(|account| peer_of(account, &peers)).collect();
    let expected = [7, 3, 9, 7, 3].map(|id| Some(PeerId(id)));
    assert_eq!(dealt, expected);
    // One peer left: every account goes to it. None: nobody to announce to.
    assert_eq!(peer_of(4, &peers[1..2]), Some(PeerId(3)));
    assert_eq!(peer_of(4, &[]), None);
}
