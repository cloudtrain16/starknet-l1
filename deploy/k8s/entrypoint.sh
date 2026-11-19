#!/usr/bin/env bash
# Starts one process of a StarknetPQ devnet in a pod, by ROLE: a block producer, a miner or the
# wallet (`spq-devnet`, in the devnet image), or the prover or a node that syncs with its proofs
# (`spq-prover`, in the prover image, prover/Dockerfile).
#
# Producers are the pods of one StatefulSet, so producer <i> is reachable by the others at
# <PRODUCER_PREFIX>-<i>.<PEER_DOMAIN>:<PORT>, whatever its address is after a restart. Producer
# <i> dials the producers before it; a miner, the wallet and the prover dial all of them. A
# syncing node dials the prover only, <PROVER_PREFIX>-0.<PROVER_DOMAIN>:<PORT>, so that every
# block it fetches comes after the prover's proofs (design section 8.4).
#
# Environment:
#   ROLE              producer | miner | wallet | prover | sync
#   POD_NAME          (producer, miner) the pod's name; its ordinal + 1 is the producer's or the
#                     miner's number. A miner without it is miner 1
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
#   RANGE_TXS, RANGE_BLOCKS, PROOF_DEPTH
#                     (prover) where a range closes: N, K and D of design section 8.7 (default:
#                     the binary's, 96, 360 and 6)
#   INSECURE_TEST_PROOFS
#                     (prover, sync) true: proofs of the insecure test format, which a prover
#                     makes in 3.4 GB and which have no security (default false); the prover and
#                     every syncing node must agree
#   PROVER_PREFIX     (sync) the prover's StatefulSet name (default prover)
#   PROVER_DOMAIN     (sync) the prover's headless Service (default provers)
#   SPQ_PRINT_COMMAND 1: print the command line and exit, to check a configuration
set -euo pipefail

role=${ROLE:?ROLE must be producer, miner, wallet, prover or sync}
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

# The proof format, which the prover and every syncing node must agree on.
proof_format() {
    case "${INSECURE_TEST_PROOFS:-false}" in
    true) args+=(--insecure-test-proofs) ;;
    false) ;;
    *)
        echo "INSECURE_TEST_PROOFS must be true or false, got $INSECURE_TEST_PROOFS" >&2
        exit 1
        ;;
    esac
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
    args+=(--producer "$((ordinal + 1))")
    for ((i = 0; i < ordinal; i++)); do
        peer "$i"
    done
    ;;
miner)
    pod=${POD_NAME:-miner-0}
    ordinal=${pod##*-}
    if ! [[ "$ordinal" =~ ^[0-9]+$ ]]; then
        echo "pod $pod does not end in a number: the miner's number is its ordinal + 1" >&2
        exit 1
    fi
    command=miner
    # Its own draws: two miners with one seed would seal the same candidates.
    args+=(--miner "$((ordinal + 1))" --seed "$((2026 + ordinal))")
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
    args+=(--txs-per-block "${TXS_PER_BLOCK:-5}")
    if [ "${SPLIT_ACCOUNTS:-true}" = true ]; then
        args+=(--split-accounts)
    fi
    for ((i = 0; i < producers; i++)); do
        peer "$i"
    done
    ;;
prover)
    binary=spq-prover
    command=prove
    proof_format
    if [ -n "${RANGE_TXS:-}" ]; then
        args+=(--range-txs "$RANGE_TXS")
    fi
    if [ -n "${RANGE_BLOCKS:-}" ]; then
        args+=(--range-blocks "$RANGE_BLOCKS")
    fi
    if [ -n "${PROOF_DEPTH:-}" ]; then
        args+=(--depth "$PROOF_DEPTH")
    fi
    for ((i = 0; i < producers; i++)); do
        peer "$i"
    done
    ;;
sync)
    binary=spq-prover
    command=sync
    proof_format
    args+=(--peer "${PROVER_PREFIX:-prover}-0.${PROVER_DOMAIN:-provers}:$port")
    ;;
*)
    echo "ROLE must be producer, miner, wallet, prover or sync, got $role" >&2
    exit 1
    ;;
esac

if [ "${SPQ_PRINT_COMMAND:-}" = 1 ]; then
    echo "$binary" "$command" "${args[@]}"
    exit 0
fi
# exec: the process must receive the pod's SIGTERM itself to stop cleanly.
exec "$binary" "$command" "${args[@]}"
