#!/usr/bin/env bash
# Starts one process of a StarknetPQ devnet in a pod: a block producer or the wallet, by ROLE.
#
# Producers are the pods of one StatefulSet, so producer <i> is reachable by the others at
# <PRODUCER_PREFIX>-<i>.<PEER_DOMAIN>:<PORT>, whatever its address is after a restart. Producer
# <i> dials the producers before it; the wallet dials all of them.
#
# Environment:
#   ROLE              producer | wallet
#   POD_NAME          (producer) the pod's name; its ordinal + 1 is the producer number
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
#   TXS_PER_BLOCK     (wallet) payments per block interval (default 5)
#   SPLIT_ACCOUNTS    (wallet) true: each account's payments go to one producer (default true)
#   SPQ_PRINT_COMMAND 1: print the command line and exit, to check a configuration
set -euo pipefail

role=${ROLE:?ROLE must be producer or wallet}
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
*)
    echo "ROLE must be producer or wallet, got $role" >&2
    exit 1
    ;;
esac

if [ "${SPQ_PRINT_COMMAND:-}" = 1 ]; then
    echo spq-devnet "$command" "${args[@]}"
    exit 0
fi
# exec: the process must receive the pod's SIGTERM itself to stop cleanly.
exec spq-devnet "$command" "${args[@]}"
