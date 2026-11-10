//! Feeds peers found by discovery (design §1, the `starknet-pq-discv5` crate) to the
//! connection manager as dial candidates.

use starknet_pq_discv5::{Discv5, discv5};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::debug;

use crate::service::NodeHandle;

/// Forwards every discovered peer's transport socket to `handle` as a dial candidate, until
/// the discovery event stream or the service ends. `discovery` and `updates` come from
/// `Discv5::start`.
pub fn forward_discovered_peers(
    discovery: Discv5,
    mut updates: mpsc::Receiver<discv5::Event>,
    handle: NodeHandle,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(update) = updates.recv().await {
            let Some(peer) = discovery.on_discv5_update(update) else {
                continue;
            };
            debug!(target: "net::discovery", socket = %peer.transport_socket, "discovered");
            if handle.add_candidate(peer.transport_socket).await.is_err() {
                return;
            }
        }
    })
}
