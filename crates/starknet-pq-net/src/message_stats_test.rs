use starknet_pq_p2p::message::TxsReply;

use super::*;

#[test]
fn figures_are_kept_per_kind_and_direction() {
    let stats = MessageStats::default();
    assert_eq!(
        stats.snapshot(),
        [MessageKindStats::default(); NUM_MESSAGE_KINDS]
    );

    let txs = Message::Txs(TxsReply::default()).kind();
    let announce = Message::TxAnnounce(vec![]).kind();
    stats.record_received(txs, 8_000);
    stats.record_received(txs, 500);
    stats.record_sent(txs, 70);
    stats.record_handling(txs, Duration::from_micros(1_500));
    stats.record_handling(txs, Duration::from_nanos(7));
    stats.record_sent(announce, 37);
    stats.record_sent(announce, 37);

    let mut expected = [MessageKindStats::default(); NUM_MESSAGE_KINDS];
    expected[txs] = MessageKindStats {
        num_received: 2,
        received_bytes: 8_500,
        num_sent: 1,
        sent_bytes: 70,
        handling_nanos: 1_500_007,
    };
    expected[announce] = MessageKindStats {
        num_sent: 2,
        sent_bytes: 74,
        ..MessageKindStats::default()
    };
    assert_eq!(stats.snapshot(), expected);
}

#[test]
fn there_is_an_entry_for_every_kind_of_message() {
    assert_eq!(NUM_MESSAGE_KINDS, 19);
    assert_eq!(
        MessageStats::default().snapshot().len(),
        Message::KIND_NAMES.len()
    );
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn a_kind_that_no_message_has_is_refused() {
    MessageStats::default().record_received(NUM_MESSAGE_KINDS, 1);
}
