# Running a devnet on Kubernetes

A network of block producers, a miner, one wallet and a node that serves the API, each in its
own pod with its own volume, and optionally a prover with its proving workers (see "The
prover").

| File | What |
|---|---|
| `../../Dockerfile` | The image: the `spq-devnet` binary and `entrypoint.sh`. |
| `entrypoint.sh` | Turns a pod's environment into its command line. |
| `config.yaml` | The network's parameters, shared by every pod. |
| `producers.yaml` | The producers: a StatefulSet (`producer-0`, `producer-1`, …) and its headless Service. |
| `miner.yaml` | The miner: one pod, the only one that hashes. Without it the producers make no blocks. |
| `wallet.yaml` | The wallet: one pod. |
| `api.yaml` | The API node: one pod that serves the JSON-RPC API inside the cluster. See "The API". |
| `api-ingress.yaml` | An HTTPS address for the API outside the cluster, on GKE. Applied on its own. |
| `kustomization.yaml` | Ties them together and names the image. |
| `pod-monitoring.yaml` | Has Google Managed Prometheus scrape the pods' metrics. Applied on its own. |
| `dashboard.json` | A Google Cloud Monitoring dashboard over those metrics. Created with `gcloud`. |
| `prover/` | The prover, its proving workers and a node that syncs from genesis, the first two from their own image. Applied on their own; see "The prover". |

A rolling update to a new image restarts every pod on its volume, and all of them come back on
the same chain and carry on. On GKE a miner does about 564,000 hashes a second on one core,
which `DIFFICULTY` in `config.yaml` is set for.

**An image that changes the chain or the storage format cannot be rolled out over a running
devnet**: deploy it with "Start over" under Operate, which says why and what a pod logs.

## How the pods find each other

Producer `i` is always `producer-<i>.producers:9000`, whatever IP its pod has. Producer `i`
dials the producers before it by that name, and the miner and the wallet dial all of them. A
producer sends its block candidates only to a miner it is connected to, never through another
producer, so the miner must reach every producer: one it does not reach gets no blocks. A name is
resolved again every 5 seconds and a peer that is down is dialed again every 5 seconds, so pods
can start, stop and restart in any order.

The wallet deals its accounts out over the producers it is connected to and announces each
account's payments to one producer only; the others learn them by relay. When a producer goes
away its accounts move to the remaining ones. Set `SPLIT_ACCOUNTS: "false"` to announce every
payment to all producers.

## The API

`api-0` is a node that produces nothing: it follows the chain, serves the JSON-RPC API for
wallets and explorers on port 9545 (`POST /v0`; the methods are in
[`docs/DEVNET.md`](../../docs/DEVNET.md)), and relays the transactions it is sent to the
producers. Inside the cluster it is `http://api:9545/v0`. From a laptop:

```
kubectl port-forward -n <namespace> svc/api 9545
curl -s -H 'Content-Type: application/json' http://127.0.0.1:9545/v0 \
    -d '{"jsonrpc":"2.0","id":1,"method":"spq_getTip","params":{}}'
```

The pod is ready only while `GET /health` answers 200, which it does once the node has synced
and its tip is the best block it stores, so the Service sends nothing to a node that is behind.
`kubectl port-forward` to the Service picks a pod without asking whether it is ready.

**People's accounts.** The wallet pod signs for the funded accounts, and a transaction from
anyone else on the same account would meet a nonce the wallet already spent. `WALLET_ACCOUNTS`
in `config.yaml` keeps the wallet to the first 500 of the 512, so accounts 500 to 511 move
only by what people send through the API. Their keys are derived from the network id like the
others, so anyone can sign for them.

**An address outside the cluster.** `api-ingress.yaml` is a GKE Ingress with a certificate, a
Service for it, a BackendConfig whose health check is `GET /health`, and a FrontendConfig that
redirects HTTP to HTTPS. Set its host name and the name of a cert-manager issuer, then
`kubectl apply -n <namespace> -f api-ingress.yaml`; the file's comments say what else it needs.
The load balancer keeps port 80 open and answers it with a redirect, so an issuer that
validates over HTTP (ACME HTTP-01) can fill the certificate, now and at each renewal, and the
API itself is served on HTTPS only. Whoever reaches the address can call the API (see
"Limits"); to limit who does, or how often, attach a Cloud Armor policy in the BackendConfig.

With a Let's Encrypt issuer over HTTP-01, expect the load balancer's address and the
certificate within about ten minutes of the apply, and the load balancer to serve the
certificate a few minutes after that; until then it serves a temporary self-signed one. Once
it does, from outside, `GET /health` answers 200, a call to `/v0` returns the tip, plain HTTP
answers 308, and a browser's preflight 204.

## Deploy

```
# From the repository root. The build argument is the commit the API's spq_getNetwork reports.
docker build --build-arg SPQ_NODE_COMMIT=$(git rev-parse --short HEAD) \
    -t <registry>/spq-devnet:<tag> .
docker push <registry>/spq-devnet:<tag>

cd deploy/k8s
kustomize edit set image spq-devnet=<registry>/spq-devnet:<tag>
kubectl apply -n <namespace> -k .
```

Before the first deployment, set in `config.yaml`:

- `BLOCK_INTERVAL_SECS` and `TXS_PER_BLOCK`: see "Tune" below.
- `DIFFICULTY`: where the difficulty starts, in expected hashes per block. The adjustment
  corrects it, so any value works; one near `miners × hash rate of one miner ×
  BLOCK_INTERVAL_SECS` starts at the right pace. Too low costs little, a burst of fast blocks
  while it rises four times per period; too high costs time, since the first period's blocks
  are that much slower.
- `PRODUCERS`, together with `replicas` in `producers.yaml`: the two must be equal.
- `NETWORK`: any number; processes of different networks refuse each other.

The cluster must provide: a storage class (the manifests use the default one, 20 GiB per
pod), a node pool where the miner gets a full core for its hashing and is not preempted, and
pod-to-pod TCP on port 9000 inside the namespace, which may need a NetworkPolicy rule.

If something in the cluster rewrites resource requests when a pod is created, as a rightsizing
tool does, exclude the namespace from it. Sealing (the miner) and signing (the wallet) each
keep a core busy, so a pod given less runs at that speed only while its node has the CPU to
spare. To see what a pod got:
`kubectl get pod -n <namespace> wallet-0 -o jsonpath='{.spec.containers[0].resources}'`.

On GKE the default storage class (`standard-rwo`) makes Persistent Disks, which N4 machines
cannot attach, so the pods keep off the `n4` machine family (`affinity` in `producers.yaml`,
`miner.yaml`, `wallet.yaml` and `api.yaml`). Drop that if the volumes are Hyperdisks.

## Tune

Two values in `config.yaml` are what to tune. The rest follows from them.

- **`BLOCK_INTERVAL_SECS`**, the block interval. The network holds it: every 60 blocks the
  difficulty is set again, to what it was times the time those blocks took over the time they
  should have taken, by at most four times either way (as in Bitcoin, with a shorter period).
  So the interval does not depend on the machines' hash rate, and a miner that joins or
  leaves is absorbed at the next period. The pool's and the wallet's timeouts are multiples of
  it: a transaction waits aside for 3 intervals, a pending block is forgotten after 6, the
  wallet announces a payment again after 6. Changing it makes another chain ("Start over").
- **`TXS_PER_BLOCK`**, the payments the wallet sends per block interval, spread evenly over it.
  A block has room for about 565 payments, so this over 565 is how full the blocks are.
  Changing it needs only a restart of the wallet.

What to expect:

- The interval is held on average, about a sixtieth above what is set: 61 seconds for a
  minute (a period that ran fast tightens the difficulty by more than an equally slow one
  eases it). Block times are spread out, as proof of work's are: with a minute a block, half
  the blocks come within 42 seconds of the one before and one in twenty takes more than three
  minutes.
- The difficulty moves once per period, in a step. A period is an hour at a minute a block.
  After a change in hash rate the blocks are off pace until the period ends, and the
  difficulty itself wanders by about a tenth from one period to the next.
- A block holds at most one payment per funded account, and a block that takes several
  intervals has that many intervals' payments waiting. So `FUNDED_ACCOUNTS` (256 if unset,
  1024 at most, another chain when changed) should be a few times `TXS_PER_BLOCK`; where it is
  not, the wallet runs out of accounts free to pay in the long blocks and the blocks come out
  less full than asked. Every pod derives the accounts' keys before it listens, about 45 ms
  of one core each under SLH-BLAKE2s-128s: 1024 take most of a minute on a full core. A pod
  has 15 minutes to open its port (its startup probe) before the kubelet restarts it.
- The payments are spread evenly: one every `BLOCK_INTERVAL_SECS / TXS_PER_BLOCK`, to the
  millisecond, and no faster than one every 10 ms.
- The pool keeps a transaction for an hour, or for 60 block intervals where that is longer.
  The block-interval histogram's buckets end at 10 minutes and the dashboard turns "Last
  block age" red at 5: both suit intervals of a minute or two, not of an hour.
- The wallet signs one payment at a time. Under SLH-BLAKE2s-128s that is about 0.4 seconds
  each on one core, so it can send at most about 150 payments a minute, and the shipped 141 a
  minute keep its core over nine tenths busy. The pod asks for a core; with less, it keeps up
  only while its node has a core to spare.
- The adjustment reads header timestamps. A timestamp must be later than its parent's and not
  far ahead of a node's clock (`docs/agents/WORKING_DESIGN.md`, 6.3); within that a producer sets
  it, so this is a rule for a network whose producers are all yours.

The shipped values are a minute a block and a quarter of a block's room in payments:
`BLOCK_INTERVAL_SECS: "60"`, `TXS_PER_BLOCK: "141"` and `FUNDED_ACCOUNTS: "512"`. Expect the
blocks a little under a quarter full, for the two reasons above: the accounts cover 3.6
intervals, and 141 signatures a minute are nearly all one core does.

## Watch

```
kubectl logs -n <namespace> -f producer-0
kubectl logs -n <namespace> -f miner-0
kubectl logs -n <namespace> -f wallet-0
kubectl logs -n <namespace> -f api-0
```

Each pod prints a status line every 30 seconds and logs the events listed in
[`docs/DEVNET.md`](../../docs/DEVNET.md#reading-the-logs). The network is healthy when every pod shows the same `h=` and `tip=`
within a block or two, the miner's `sealed` grows with the height, and the wallet's `confirmed`
follows `sent`.

## Metrics

Every pod with a node, the prover's and the syncer's included, answers `GET /metrics` on
port 9464 (`METRICS_PORT` in `config.yaml`; `0` turns it off) with its figures in the Prometheus text format: the status line's and a few more, listed
in [`docs/DEVNET.md`](../../docs/DEVNET.md#metrics). Counters count since the pod started, so they start over at a
restart, which `rate()` and `increase()` allow for.

- **Google Managed Prometheus** (GKE's managed collection):
  `kubectl apply -n <namespace> -f pod-monitoring.yaml`. The samples carry `namespace`, `pod`
  and `container`, and reach Cloud Monitoring within about two minutes. Managed Prometheus
  keeps its own count of a counter, from the first value it scrapes, so a counter read on its
  own there is not the pod's figure (it reads lower); use `rate()` or `increase()`.
- **A Prometheus of your own** that finds targets by annotation: the pods carry
  `prometheus.io/scrape`, `prometheus.io/port` and `prometheus.io/path`.
- **By hand:** `kubectl port-forward -n <namespace> producer-0 9464` and
  `curl localhost:9464/metrics`.

### The dashboard

`dashboard.json` is a Cloud Monitoring dashboard, "Starknet L1 devnet". Its first screen is an
overview:

- seven numbers: the chain height, the time since the last block, whether the nodes agree on
  the tip, the processes reporting, the wallet's payments waiting, and the faults and the
  container restarts of the last hour;
- three charts: the block interval against its target, payments sent against payments
  included, and the tip's height;
- a table with one row per scraped pod: height, peers, pool, CPU, memory, database size and
  time up.

Under it are five groups of panels that start collapsed: chain and mining, transactions,
what the signature scheme costs, peer-to-peer traffic, and the pods' resources. A panel that draws one line per process where the lines should overlap, or a line
that should stay at zero, belongs in the overview as a number or a table column, not in a
group as a chart.

It reads the metrics Managed Prometheus collects, so `pod-monitoring.yaml` must be applied
first. A dashboard widget has a title and no description, so what each panel shows is written
in "How to read this dashboard", a sixth collapsed group at the end; keep it in step with
the panels.

```
gcloud monitoring dashboards create --project <project> --config-from-file dashboard.json
```

To change it, edit the file and update the dashboard in place. The API wants the `etag` of the
current version, which the file leaves out:

```
etag=$(gcloud monitoring dashboards describe <dashboard id> --project <project> --format='value(etag)')
jq --arg etag "$etag" '. + {etag: $etag}' dashboard.json > /tmp/dashboard.json
gcloud monitoring dashboards update <dashboard id> --project <project> --config-from-file /tmp/dashboard.json
```

`gcloud monitoring dashboards create --validate-only` checks a file without saving it. It
prints "Created" and an id all the same, and no dashboard has that id.

The file is about one devnet: the resource charts, the table, the restarts and the guide name
the namespace `starknet-pq`, and the event annotations' filters name the cluster `dev-01` and
the namespace. Change all of them for another devnet. The file is in the form the API returns
it (`gcloud monitoring dashboards describe`, without `name` and `etag`): the API drops a zero
`xPos` or `yPos` and adds an empty `style` to text tiles.

Two of the numbers change colour at values that suit the shipped `config.yaml`, so change
them with it:

- "Last block age" turns red at 5 minutes, for blocks a minute apart.
- "Payments waiting" turns yellow at 423, three blocks of `TXS_PER_BLOCK`
  141. One slow block alone leaves more than a block's worth waiting.

A threshold on a whole number sits half a step before it (`1.5` for red at 2 tips, `5.5` for
red below 6 processes: three producers, the miner, the wallet and the API node, `422.5`): the API's reference says in one place that a
value equal to the threshold crosses it and in another that it must be beyond it.

The numbers set `outputFullDuration`, without which the console shows a value minutes old
over a 15-minute range.

"Distinct tips" is the lowest count of the last two minutes
(`min_over_time(count(...)[2m:15s])`). The pods are scraped a few seconds apart, so the count
itself is 2 for a moment around every block.

Each of the table's seven queries keeps the one label `pod`, and the table puts the values of
one pod on one row. The two `kubernetes_io:` queries rename `pod_name` to `pod` with
`label_replace` and keep the scraped pods alone (`and on (pod) spq_info`): a pod of the
namespace that exposes no metrics would add a row of two values and nothing else. The value
columns have the ids `value`, `value-1`, `value-2` and so on, in the order of the queries, and
`columnSettings` names them; without it the console calls them "Latest Value (A)", "(B)" and
so on. A title of a number is cut at about 19 characters in a tile 6 columns wide.

The two resource charts of the "Resources" group take the scraped pods alone, as the table
does, so the proving workers are in none of them, and the prover and the syncer are in all of
them. On the shipped devnet with the prover deployed and `syncer` scaled to 0, expect
`count(spq_info)` to be 7: the six node pods and `prover-0`. To check a change to the file,
ask Managed Prometheus each of its queries directly (each should return data, and the
table's should return `pod` as their only label), update the dashboard, and see that
`describe` returns the file as it is.

The two panels on what a received transaction costs (time to verify it, bytes received)
read the producers only and divide by `spq_signatures_verified_total`. The wallet's node also
verifies the payments it submits itself, which no message carried, so it would skew them. On
a producer the figure is still an approximation: any transaction that is dropped before its
signature is looked at adds its bytes and a little handling time, and no verification. Among
them: a reply that arrives after the request went to another peer, a transaction the node
already holds, one that can never be included, one the state refuses, and one whose signature
is already known to be invalid.

The markers on the charts are event annotations: changes to the devnet's StatefulSets, and pods
that crash, cannot be scheduled or fail to create a container, on `dev-01` in `starknet-pq`
only. Without `annotations` in the file the console shows its default events for the whole
project. A `kubectl diff` leaves the same audit entry as an apply, so it shows as a change too.

Rates over a window need the window full of samples: after the pods restart or collection
starts, a panel that divides one rate by another can be off by a factor of a few until its
window (the range in brackets in its query, from 5 minutes to an hour) has passed.
`spq_miner_seals_sent_total` counts a miner's seals since it started, the ones whose blocks
lost a race included, while `spq_chain_own_blocks` counts a producer's blocks on the whole
chain: the two are not compared.

The metric names in the file are checked by a test of `starknet-pq-devnet`, since a panel on
a name no process exposes stays empty without anyone noticing.

Queries a dashboard starts from, with `pod` as the label that tells the processes apart:

| Question | Query |
|---|---|
| Do the pods agree on the tip? (1 = yes) | `count(count_values("tip", spq_chain_tip_hash_prefix))` |
| How far apart are they? | `max(spq_chain_height) - min(spq_chain_height)` |
| Seconds since the last block | `time() - max(spq_chain_tip_timestamp_seconds)` |
| Blocks per minute | `max(delta(spq_chain_height[5m])) / 5` |
| Hash rate of each miner | `rate(spq_miner_hashes_total[2m]) and on (pod) spq_info{role="miner"}` |
| Seals a miner sent per minute, and those that came too late | `60 * rate(spq_miner_seals_sent_total[10m])`, `60 * rate(spq_miner_seals_stale_total[10m])` |
| Gas per block, mean | `delta(spq_chain_gas[10m]) / (delta(spq_chain_height[10m]) > 0)` |
| Transactions per block, mean | `(increase(spq_chain_txs_connected_total[10m]) - increase(spq_chain_txs_disconnected_total[10m])) / ((increase(spq_chain_blocks_connected_total[10m]) - increase(spq_chain_blocks_disconnected_total[10m])) > 0)` |
| Payments per block the wallet asks for | `max(spq_block_interval_target_seconds) / max(spq_wallet_payment_interval_seconds)` |
| Gas per block the wallet asks for | `max(spq_block_interval_target_seconds) / max(spq_wallet_payment_interval_seconds) * max(spq_wallet_payment_gas)` |
| Payments waiting for a block | `spq_wallet_txs_pending` |
| Transactions per second on the chain | `max(rate(spq_chain_txs_connected_total[5m]) - rate(spq_chain_txs_disconnected_total[5m]))` |
| Block interval, median and 95th percentile | `histogram_quantile(0.5, sum by (le) (rate(spq_block_interval_seconds_bucket[30m])))`, and `0.95` |
| Time to inclusion, 95th percentile | `histogram_quantile(0.95, sum by (le) (rate(spq_wallet_inclusion_seconds_bucket[15m])))` |
| Time to sign a payment, mean | `sum(rate(spq_wallet_signing_seconds_sum[15m])) / sum(rate(spq_wallet_signing_seconds_count[15m]))` |
| Time to handle a received transaction on a producer, mean (mostly its signature verification) | `(rate(spq_message_handling_seconds_total{message="Txs"}[5m]) / ignoring (message) rate(spq_signatures_verified_total[5m])) and on (pod) spq_info{role="producer"}` |
| Bytes on the wire by kind of message | `sum by (message) (rate(spq_message_bytes_total{direction="sent"}[5m]))` |
| Database growth | `deriv(spq_storage_file_bytes[30m])` |

## The prover

The prover (design section 8.9) is a node that does not mine. It follows the chain, gives
ranges of it to its proving workers, folds each range's proof onto one chain proof and gives
its node the result, which the node verifies, keeps and serves. Every other node but the miner
verifies proofs of the network's format: it asks its peers for proven ranges every 10 seconds
and extends its proven chain over the blocks it holds, and a node that is behind syncs from
proofs, without the signatures they cover. Nothing depends on the prover: without it the
nodes verify every signature, as they do past the last proof. Its files are in `prover/`,
applied on their own:

| File | What |
|---|---|
| `../../prover/Dockerfile` | The prover image: the `spq-prover` binary, built on the prover workspace's nightly toolchain for x86-64 machines with AVX2 (not GCE's oldest N1 machines), and `entrypoint.sh`. |
| `prover/prover.yaml` | The prover: a StatefulSet (`prover-0`) with its volume, behind the headless Service `provers`; and `prover-worker`, a Deployment of proving workers. |
| `prover/syncer.yaml` | `syncer`, a node that syncs from genesis, at 0 replicas. It runs the devnet image. |
| `prover/kustomization.yaml` | Ties them together and names the two images. |

### Deploy the prover

After the devnet, in the same namespace, whose `spq-network` ConfigMap it reads:

```
docker build -f prover/Dockerfile -t <registry>/spq-prover:<tag> .   # from the repository root
docker push <registry>/spq-prover:<tag>

cd deploy/k8s/prover
kustomize edit set image spq-prover=<registry>/spq-prover:<tag>
kustomize edit set image spq-devnet=<registry>/spq-devnet:<tag>     # the devnet's image
kubectl apply -n <namespace> -k .
kubectl apply -n <namespace> -f ../pod-monitoring.yaml   # scrapes the prover and the syncer too
```

The syncer runs the devnet's image, which must have this entrypoint: an image built before
it refuses `ROLE=sync`, and the syncer restarts in a loop. The prover dials every producer,
like the wallet, and its workers dial the prover. Both of their pods keep off N1 machines,
some of which lack AVX2. The
network's scheme must be `SLH-BLAKE2s-128s`, the one the proofs cover; the prover refuses to
start otherwise. `PROOFS` in `config.yaml` is the format every node verifies and the prover
makes: `standard`, or `insecure-test`, which has no security and lets a worker prove in about
4 GB. With `none` the nodes verify every signature and ask for no proof, and the prover and
its workers refuse to start. The prover keeps its proofs on its volume and stops on a volume
whose chain proof is of another format, so change `PROOFS` with "Start over".

**Replacing signatures.** With `REPLACE_SIGNATURES` true in `config.yaml`, every producer but
`producer-0`, the wallet, the API node and the syncer drop the signature of each transaction
their proven chain covers, and keep its record (`docs/DEVNET.md`). `producer-0` keeps them for
the miner, which has no verifier and syncs by signatures, and the prover's node keeps them to
prove from. A change needs an image with `--replace-signatures` and a restart of those pods,
not "Start over": a node goes through the blocks proven before as well, about 8,000
transactions a second. The volumes' files do not shrink; later rows reuse the space.

**Workers.** The prover proves nothing itself. Each worker asks for 28 cores and 18 GiB, a
machine of 32 vCPUs to itself, and can be on a spot machine: a worker that goes away costs the
range it was proving, which the prover gives to another. Add the node selector and toleration
of the cluster's spot pool to the `prover-worker` Deployment. A worker serves no metrics and
is not scraped; the dashboard's resource charts show the scraped pods alone. The workers' port is not
authenticated or encrypted, so keep it inside the cluster; the prover's node verifies every
proof a worker sends.

**Settings.** `spq-prover prove`'s range flags are read from `RANGE_SIGNATURES`,
`RANGE_BLOCKS`, `RANGE_DEPTH`, `RANGES_IN_FLIGHT` and `REORG_DEPTH`, which `config.yaml`
leaves unset. By default a range closes at the first block that brings it to 96 signatures,
or at its 360th block if it holds a signature by then (one with none stays open); a block is
taken once 6 are above it; and 16 ranges wait for their proofs at once (`spq-prover --help`).
Under the shipped load a block holds up to 141 signatures, and usually somewhat fewer ("Tune"),
so a range is one to four blocks. A change needs only a restart of the prover pod.

**What to expect** under the standard format, with the shipped `config.yaml`. A worker's
process peaks near 29 GB, so the spot pool needs machines of 32 vCPUs with more than 32 GB
(an n2-standard-32, not an n2-highcpu-32). The proving figures below were measured on
n2-highcpu-32 machines (Intel at 2.8 GHz) under the previous standard format (a 2^20-row
trace, 23 queries) and are to be measured again; on a 32-core machine the current format
proves 3 signatures in about 17.7 seconds and 6 in about 23.8:

- **Proving.** A worker proves about 34 signatures a minute, about 1.8 seconds per signature
  whatever the range's size. A range's proof is a tree of leaves of 3 signatures and folds,
  about 2.7 seconds each. Folding a range's proof onto the chain proof takes 2.5 to 5 seconds,
  and about 12 as the first job of a worker that has just started. A worker's process takes 13
  to 16 GiB, and the pod peaks near 16.2 GiB. The same machine, alone, proves 96 signatures in
  about 170 seconds with `authorization_proof_cost prove 96` (the example of
  `circuit_proofs`), and sets its circuits up in about 1.3 seconds.
- **How far the proofs trail the tip.** A block is taken once 6 are above it, and a range is
  whole blocks proven by one worker, so a block of N signatures is proven about 1.8 × N
  seconds after it is 6 deep: 4 minutes for 141. Expect the proven chain to trail the tip by
  10 to 19 blocks, about 13 on average.
- **How many workers.** The signatures the chain takes per minute × 1.8 / 60, and one more to
  catch up after a slow stretch. The shipped 141 payments a minute keep about 4.2 workers
  busy, so the manifest has 5; a load of 100 a minute keeps 3 busy, and 4 keep pace with it.
- **Size.** A proof is 1,185,676 bytes whatever it covers: 151 signatures' worth. A node takes a
  range's records and the chain proof in one reply, and the bodies of its transactions
  (about 128 bytes each) in place of the signed transactions (about 8,000 bytes each).
- **Verifying.** A node verifies a chain proof in about 73 ms on one core, whatever it covers.
  The prover's node verifies each proof a worker sends, and every other node each listing it
  takes: a producer on shared e2 cores spends 0.2 to 0.3 seconds handling a listing, where a
  signature takes it about 1.7 ms.

### Try a sync from proofs

`syncer` keeps its chain in an `emptyDir`, so every new pod syncs the whole chain from genesis:

```
kubectl scale -n <namespace> deployment syncer --replicas=1
kubectl logs -n <namespace> -f deployment/syncer
kubectl scale -n <namespace> deployment syncer --replicas=0
```

A node at genesis asks a peer for its proven ranges, fetches the blocks they cover with the
bodies of their transactions in place of the signatures, executes them in memory, verifies the
one proof and only then writes them, in one write: the log shows a `new tip` line whose
`added=` is the number of blocks. The rest of the chain, past the peers' last proof, it syncs by
signatures. Applying `prover/` again scales `syncer` back to 0.

What to expect: a syncer next to a copy of it with `PROOFS` set to `none`, which verifies
every signature, both on e2-standard-4 machines.

| Chain | | From proofs | By signatures |
|---|---|---|---|
| Height 48, about 4,000 transactions | Time to the tip | 1.1 s, of which 0.3 s for blocks 1 to 38 from one proof | 5.6 s |
| | Signatures verified, at height 49 | 1,168 | 4,099 |
| Height 71, 6,173 transactions | Time to the tip | 2.8 s, of which 0.6 s for blocks 1 to 57 from one proof | 7.0 s |
| | Signatures verified | 1,482 | 6,228 |
| | Bytes received | 13.2 MB | 50.5 MB |

The 4,750 transactions of blocks 1 to 57 come as 0.61 MB of bodies and a 0.18 MB reply of
proven ranges, in place of about 38 MB of signed transactions. The rest of the bytes are the
blocks past the proof and the payments the producers relay to any node. A checkpoint falls
every 262,144 entries (`CHECKPOINT_ENTRIES`), about 2,600 blocks under the shipped load, so
until then a node at genesis takes the whole proven chain in one interval.

### Operate the prover

- **Restart:** `kubectl delete pod -n <namespace> prover-0`. It comes back on its volume and
  goes on from the end of its node's proven chain; the ranges its workers were proving are
  proven again. A worker dials the prover again within 10 seconds of losing it.
- **More or fewer workers:** `kubectl scale -n <namespace> deployment prover-worker
  --replicas=N`.
- **Start the prover over** (after the devnet started over, or for another `PROOFS`), from
  the repository root:
  ```
  kubectl delete -n <namespace> -k deploy/k8s/prover
  kubectl delete -n <namespace> pvc -l app=spq-prover
  kubectl apply -n <namespace> -k deploy/k8s/prover
  ```
- **Check a configuration without a cluster**, from the repository root: `ROLE=prover
  PRODUCERS=3 NETWORK=1 SCHEME=SLH-BLAKE2s-128s SPQ_PRINT_COMMAND=1 deploy/k8s/entrypoint.sh`,
  and `ROLE=prover-worker` or `ROLE=sync` for the others.

## Operate

- **Restart a pod:** `kubectl delete pod producer-1`. It stops on SIGTERM, comes back on its
  volume at the height it stored, and catches up.
- **Add a producer:** raise `PRODUCERS` and `replicas` by one and apply. The new pod syncs from
  the others; restart the wallet, the miner and the API node (`kubectl delete pod wallet-0
  miner-0 api-0`) so they dial the new one. Until the miner does, the new producer gets no blocks. The block interval
  does not change: producers do not hash.
- **Add a miner:** raise `replicas` in `miner.yaml` and apply. `miner-1` seals with its own draws. Blocks come faster until the period ends, then the difficulty
  takes the new miner in.
- **Start over** (new chain; new `BLOCK_INTERVAL_SECS`, `DIFFICULTY`, `SCHEME`, `NETWORK` or
  `FUNDED_ACCOUNTS`; or an image with another storage format): a volume is bound to the
  parameters and the storage format version it was created with, there is no migration, and
  a pod refuses to start on a volume of other ones, then restarts in a loop. On a volume with
  another genesis block (another `NETWORK` or `DIFFICULTY`) it exits with "holds the chain of
  another network"; with another scheme, set of funded accounts or difficulty adjustment,
  with "holds the chain of a network with other parameters"; on a file of another format,
  with "the storage has format version ..., this build reads version ...". Pods that share no
  protocol version refuse each other. The same goes for a `DATA_DIR` of `scripts/devnet.sh`
  written with other parameters: the processes exit at once, with the error in
  `devnet-logs/`. To start over, delete the volumes:
  ```
  kubectl delete -n <namespace> -k .
  kubectl delete -n <namespace> pvc -l app=spq-producer
  kubectl delete -n <namespace> pvc -l app=spq-miner
  kubectl delete -n <namespace> pvc -l app=spq-wallet
  kubectl delete -n <namespace> pvc -l app=spq-api
  kubectl apply -n <namespace> -k .
  ```
  With the prover, start it over too ("Operate the prover").
- **Check a configuration without a cluster:**
  `ROLE=producer POD_NAME=producer-2 PRODUCERS=3 NETWORK=1 BLOCK_INTERVAL_SECS=60
  SCHEME=SLH-BLAKE2s-128s SPQ_PRINT_COMMAND=1 ./entrypoint.sh` prints the command line.

## Limits

- Connections are not encrypted or authenticated: anything that can reach port 9000 can
  connect as a peer. Keep the Service inside the cluster.
- One cluster only. Producers in other clusters would need addresses reachable from outside.
- Peers are the fixed names above; discovery is not wired in.
- The funded accounts' keys are derived from the network id: anyone who knows it can sign for
  them.
- One wallet per network.
- The API is not authenticated and not rate-limited beyond the size of a request and of a
  batch, and it allows calls from any web page: whoever reaches it can read every account and
  send transactions. Keep its Service inside the cluster, or put a load balancer that limits
  clients in front of it (a Cloud Armor policy with `api-ingress.yaml`, "The API").
- The miner works on a simulated Bitcoin mining job inside the binary. No Bitcoin node or
  pool is involved, and the protocol pays the miner nothing.
- Processes started with different block intervals, or one of them with a fixed difficulty,
  are not told apart when they connect: the genesis block is the same. They agree on the first
  60 blocks, then each drops the other for a wrong target, again at every redial. Every pod
  takes its parameters from the one ConfigMap, which is what keeps this from happening.
- The liveness probe only checks that the port accepts connections.
- A node reads its chain back from its volume before it opens its port, and that grows with
  the chain: expect 2.5 to 3 minutes at height 1,790, and 5 when redb first repairs a file
  left by a kill. The startup probe allows 15 minutes, so a devnet that runs long enough
  outgrows it, and its pods restart in a loop until it is raised.
- The metrics endpoint is not authenticated or encrypted either, and there is no Service for
  it: it is reached at a pod's address, inside the cluster.
