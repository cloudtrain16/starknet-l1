#!/usr/bin/env bash
# Starts one process of a StarknetPQ devnet in a pod, by ROLE: a block producer, a miner, the
# wallet, a node that serves the API or a node that only syncs (`spq-devnet`, in the devnet
# image), or the prover or one of its proving workers (`spq-prover`, in the prover image,
# prover/Dockerfile).
#
# Producers are the pods of one StatefulSet, so producer <i> is reachable by the others at
# <PRODUCER_PREFIX>-<i>.<PEER_DOMAIN>:<PORT>, whatever its address is after a restart. Producer
# <i> dials the producers before it; a miner, the wallet, an API node, a syncing node and the
# prover dial all of them. A proving worker has no node: it dials the prover's port for
# workers, <PROVER_PREFIX>-0.<PROVER_DOMAIN>:<PROVER_WORKERS_PORT>.
#
# Environment:
#   ROLE              producer | miner | wallet | api | sync | prover | prover-worker
#   POD_NAME          (producer, miner) the pod's name; its ordinal + 1 is the producer's number,
#                     and a miner's seed is made from its ordinal. A miner without it is
#                     miner-0
#   PRODUCERS         number of producers in the network
#   NETWORK, SCHEME   the network's id and signature scheme, the same in every process
#   BLOCK_INTERVAL_SECS  the block interval the network holds (default 10), the same in every
#                     process: the difficulty is adjusted to it
#   DIFFICULTY        expected hashes per block at the start (default: the binary's), the
#                     same in every process; the adjustment corrects it
#   FUNDED_ACCOUNTS   accounts the genesis state funds (default: the binary's, 256), the same
#                     in every process
#   PRODUCER_PREFIX   the producers' StatefulSet name (default producer)
#   PEER_DOMAIN       the producers' headless Service (default producers)
#   PORT              the port every process listens on (default 9000)
#   DATA_DIR          where the chain and the state are kept (default /data)
#   STATUS_SECS       seconds between status lines (default 30)
#   METRICS_PORT      the port that answers GET /metrics for Prometheus (default 9464); 0 for
#                     no metrics endpoint
#   JOB_REFRESH_SECS  (miner) seconds after which the candidate to seal is drawn again
#                     (default: the binary's)
#   TXS_PER_BLOCK     (wallet) payments per block interval (default 5)
#   SPLIT_ACCOUNTS    (wallet) true: each account's payments go to one producer (default true)
#   WALLET_ACCOUNTS   (wallet) pay only between the first WALLET_ACCOUNTS funded accounts and
#                     leave the others to people (default: all of them)
#   API_PORT          (api) the port that serves the JSON-RPC API, POST /v0, and GET /health
#                     (default 9545)
#   PROOFS            (every role but miner) the proof format: standard (the default),
#                     insecure-test (no security at all, for trying the prover on small
#                     machines) or none (a node that verifies no proof and asks for none; not
#                     for the prover or its workers). Every node of a network must agree
#   REPLACE_SIGNATURES
#                     (producer, wallet, api, sync) true: the node drops the signatures its
#                     proven chain covers (`--replace-signatures`; default false). Producer 0
#                     keeps them, for the miner, which syncs by signatures. Ignored with
#                     PROOFS=none, where no node holds a proof to replace them by
#   PROVER_WORKERS_PORT
#                     (prover, prover-worker) the prover's port that its proving workers
#                     connect to (default 9100)
#   RANGE_SIGNATURES, RANGE_BLOCKS, RANGE_DEPTH, RANGES_IN_FLIGHT, REORG_DEPTH
#                     (prover) `spq-prover prove`'s --range-signatures, --range-blocks,
#                     --range-depth, --ranges-in-flight and --reorg-depth (default: the
#                     binary's)
#   PROVER_PREFIX     (prover-worker) the prover's StatefulSet name (default prover)
#   PROVER_DOMAIN     (prover-worker) the prover's headless Service (default provers)
#   SPQ_PRINT_COMMAND 1: print the command line and exit, to check a configuration
set -euo pipefail

role=${ROLE:?ROLE must be producer, miner, wallet, api, sync, prover or prover-worker}
producers=${PRODUCERS:?PRODUCERS must be the number of producers}
network=${NETWORK:?NETWORK must be the network id}
scheme=${SCHEME:?SCHEME must be the signature scheme}
prefix=${PRODUCER_PREFIX:-producer}
domain=${PEER_DOMAIN:-producers}
port=${PORT:-9000}

args=(--listen "0.0.0.0:$port" --network "$network" --scheme "$scheme"
    --block-interval-secs "${BLOCK_INTERVAL_SECS:-10}"
    --data-dir "${DATA_DIR:-/data}" --status-secs "${STATUS_SECS:-30}")
if [ -n "${DIFFICULTY:-}" ]; then
    args+=(--difficulty "$DIFFICULTY")
fi
if [ -n "${FUNDED_ACCOUNTS:-}" ]; then
    args+=(--funded-accounts "$FUNDED_ACCOUNTS")
fi

metrics_port=${METRICS_PORT:-9464}
if [ "$metrics_port" != 0 ]; then
    args+=(--metrics-listen "0.0.0.0:$metrics_port")
fi

peer() {
    args+=(--peer "$prefix-$1.$domain:$port")
}

# The proof format, which every node of the network must agree on. A miner takes no proof.
proofs=${PROOFS:-standard}
case "$proofs" in
standard | insecure-test | none) ;;
*)
    echo "PROOFS must be standard, insecure-test or none, got $proofs" >&2
    exit 1
    ;;
esac
proof_format() {
    case "$proofs" in
    insecure-test) args+=(--insecure-test-proofs) ;;
    none) args+=(--no-proofs) ;;
    esac
}

# Whether a node drops the signatures its proven chain covers. Not the miner's or the prover's:
# they take no such flag. With PROOFS=none no node holds a proof, so there is nothing to
# replace, and the node would refuse the flag.
replace=${REPLACE_SIGNATURES:-false}
case "$replace" in
true | false) ;;
*)
    echo "REPLACE_SIGNATURES must be true or false, got $replace" >&2
    exit 1
    ;;
esac
replace_signatures() {
    if [ "$replace" = true ] && [ "$proofs" != none ]; then
        args+=(--replace-signatures)
    fi
}

# A flag of `spq-prover prove` from the variable of that name, when it is set.
prover_flag() {
    if [ -n "${!2:-}" ]; then
        args+=("$1" "${!2}")
    fi
}

# The prover and its workers make proofs, so they need a format.
needs_proofs() {
    if [ "$proofs" = none ]; then
        echo "PROOFS=none: a $role makes proofs, set PROOFS to standard or insecure-test" >&2
        exit 1
    fi
}

binary=spq-devnet

case "$role" in
producer)
    pod=${POD_NAME:?POD_NAME must be the pod name}
    ordinal=${pod##*-}
    if ! [[ "$ordinal" =~ ^[0-9]+$ ]] || [ "$ordinal" -ge "$producers" ]; then
        echo "pod $pod is not one of the $producers producers $prefix-0..$prefix-$((producers - 1))" >&2
        exit 1
    fi
    command=run
    proof_format
    # Producer 0 keeps every signature: every other node dials it, and the miner, which has
    # no verifier, syncs the proven blocks by their signatures.
    if [ "$ordinal" -gt 0 ]; then
        replace_signatures
    fi
    args+=(--producer "$((ordinal + 1))")
    for ((i = 0; i < ordinal; i++)); do
        peer "$i"
    done
    ;;
miner)
    pod=${POD_NAME:-miner-0}
    ordinal=${pod##*-}
    if ! [[ "$ordinal" =~ ^[0-9]+$ ]]; then
        echo "pod $pod does not end in a number: the miner's seed is made from its ordinal" >&2
        exit 1
    fi
    command=miner
    # Its own draws: two miners with one seed would seal the same candidates.
    args+=(--seed "$((2026 + ordinal))")
    if [ -n "${JOB_REFRESH_SECS:-}" ]; then
        args+=(--job-refresh-secs "$JOB_REFRESH_SECS")
    fi
    # Candidates are not relayed: a miner is connected to every producer.
    for ((i = 0; i < producers; i++)); do
        peer "$i"
    done
    ;;
wallet)
    command=wallet
    # A configuration from before payments were counted per block would otherwise run at
    # the default pace without a word.
    if [ -n "${TXS_PER_MINUTE:-}" ]; then
        echo "TXS_PER_MINUTE is no longer read: set TXS_PER_BLOCK, the payments per block interval" >&2
        exit 1
    fi
    proof_format
    replace_signatures
    args+=(--txs-per-block "${TXS_PER_BLOCK:-5}")
    if [ "${SPLIT_ACCOUNTS:-true}" = true ]; then
        args+=(--split-accounts)
    fi
    if [ -n "${WALLET_ACCOUNTS:-}" ]; then
        args+=(--wallet-accounts "$WALLET_ACCOUNTS")
    fi
    for ((i = 0; i < producers; i++)); do
        peer "$i"
    done
    ;;
api)
    # A node that produces nothing: it follows the chain, answers the API from it and relays
    # the transactions it is sent to the producers.
    command=run
    proof_format
    replace_signatures
    args+=(--api-listen "0.0.0.0:${API_PORT:-9545}")
    for ((i = 0; i < producers; i++)); do
        peer "$i"
    done
    ;;
sync)
    # A node that produces and serves nothing: it syncs from its volume on, from proofs where
    # its peers hold them, and follows the chain.
    command=run
    proof_format
    replace_signatures
    for ((i = 0; i < producers; i++)); do
        peer "$i"
    done
    ;;
prover)
    needs_proofs
    binary=spq-prover
    command=prove
    proof_format
    args+=(--workers-listen "0.0.0.0:${PROVER_WORKERS_PORT:-9100}")
    prover_flag --range-signatures RANGE_SIGNATURES
    prover_flag --range-blocks RANGE_BLOCKS
    prover_flag --range-depth RANGE_DEPTH
    prover_flag --ranges-in-flight RANGES_IN_FLIGHT
    prover_flag --reorg-depth REORG_DEPTH
    for ((i = 0; i < producers; i++)); do
        peer "$i"
    done
    ;;
prover-worker)
    needs_proofs
    binary=spq-prover
    command=work
    # A worker is not a node: none of the node's flags.
    args=(--prover "${PROVER_PREFIX:-prover}-0.${PROVER_DOMAIN:-provers}:${PROVER_WORKERS_PORT:-9100}")
    proof_format
    ;;
*)
    echo "ROLE must be producer, miner, wallet, api, sync, prover or prover-worker, got $role" >&2
    exit 1
    ;;
esac

if [ "${SPQ_PRINT_COMMAND:-}" = 1 ]; then
    echo "$binary" "$command" "${args[@]}"
    exit 0
fi
# exec: the process must receive the pod's SIGTERM itself to stop cleanly.
exec "$binary" "$command" "${args[@]}"
