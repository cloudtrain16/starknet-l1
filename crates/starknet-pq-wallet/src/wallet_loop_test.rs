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
