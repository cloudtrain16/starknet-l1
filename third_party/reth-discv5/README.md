# starknet-pq-discv5

Starknet L1 peer discovery: a thin wrapper around [sigp/discv5](https://github.com/sigp/discv5)
(Ethereum's Discovery v5), adapted from reth's `reth-discv5` crate. Provenance, the changes from
upstream and how to merge reth updates are in [SOURCE.md](SOURCE.md).

- Nodes publish a signed node record (ENR) with their IP address, discovery (UDP) port, transport
  (TCP) port and Starknet L1 network id (key `spq`), and find each other through a Kademlia routing
  table. New nodes start from boot nodes given as signed ENRs.
- Packets carry the protocol id `spqdv5`, so Starknet L1 discovery never mixes with Ethereum's
  (`discv5`). Peers advertising another Starknet L1 network id are dropped.

## Disclaimer: discovery is not post-quantum secure

This crate uses classical cryptography only, and a large quantum computer breaks it:

- Node records are signed with secp256k1, so records can be forged under any node id.
- Node ids are derived from those classical public keys.
- Discovery sessions derive their keys from an elliptic-curve Diffie-Hellman exchange.

This is accepted for now because:

- **Safety does not depend on discovery.** Everything relayed between nodes is self-verifying:
  block headers by proof of work, transactions by their signatures, and nonces and balances by
  the node's own execution.
- **Discovery carries only public data** (IP addresses, ports, public keys, network id), so
  recording it now and decrypting it later reveals nothing.
- **The worst case is liveness.** Forged records let an attacker try to eclipse a node
  (surround it with its own peers) to delay or hide blocks. Not forged blocks or transactions, stolen
  funds, or broken privacy.
- **It can't be fixed inside standard discv5.** An ENR is at most 300 bytes (EIP-778); an ML-DSA-44
  public key is 1,312 bytes and its signature 2,420 bytes.

Planned, not implemented here: peers authenticate each other on the transport connection with a
hybrid post-quantum + classical signature bound to the TLS session, and the ENR carries a 32-byte
hash of the post-quantum public key.

Status: accepted for testnet; to be reviewed before mainnet.
