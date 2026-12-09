# Demo wallet (dev and testing only)

A web wallet for testing Starknet L1 transactions on a devnet by hand: a tool for developers
and testers, not for users. It signs with devnet keys, keeps their seeds unencrypted in the
browser's storage, and must never touch anything of value.

- Status: make an account in the browser, mint tokens into it from the devnet's faucet, send
  immediate transfers (up to 16 recipients in one transaction, typed or pasted as a list), follow each to its block, and watch accounts' balances change block by
  block. The status line in the header opens a chain panel: the last 20 blocks, their pace,
  throughput and fill, and any block's figures and transactions, all from `spq_getBlock`.

It signs and prices transactions with `ledger_core` itself, compiled to WebAssembly, so its
encoding, hashes, signatures and gas are the node's.

## Accounts and Mint

- **Accounts made in the browser.** A random seed of the scheme's length, drawn with
  `crypto.getRandomValues` and kept in the browser's storage. In today's transaction format an
  address is its key's hash, so the account needs nothing more: the first transfer into it
  creates its record.
- **The faucet.** One account the genesis funds, the last one by default (511 of 512), whose
  key every wallet derives, as anyone can derive a devnet's funded keys. Mint is a transfer from
  the faucet to your account; the faucet pays the fee. It sends one transaction per block, since the pool holds one per
  account: when it is busy, Mint waits for the next block and tries again, up to 5 times.
- **The last twelve funded accounts** (500 to 511 of 512) are left to people: the faucet and,
  for people who want a funded key, the other eleven. The wallet reads how many accounts the
  devnet funds from the node. The devnet's load wallet stays off them when it runs with
  `--wallet-accounts` set to the funded count less twelve (`WALLET_ACCOUNTS=500` of 512);
  otherwise it races anyone using those accounts for their nonces, the faucet included.

## The node API

The browser calls the node's JSON-RPC API directly, at `NEXT_PUBLIC_SPQ_RPC_URL` (`POST /v0`,
params by name): the methods listed in
[`docs/DEVNET.md`](../../docs/DEVNET.md#the-json-rpc-api). `lib/nodeApi.ts` is the one file that knows
the wire format: its request and answer shapes and its error codes. The app is a static site: no
server route, no token. A deployment's endpoint may answer only some networks; the wallet says so
when it gets a 403.

## Layout

| Path | What |
| --- | --- |
| `signer/` | A Rust crate in a Cargo workspace of its own: `ledger_core` compiled to WebAssembly with wasm-bindgen. It derives the devnet's funded keys (`funded_seed`, a copy of the devnet's, checked against addresses the devnet's tests pin too) and keys from browser-drawn seeds, builds, prices and signs transfers, and decodes transactions. |
| `lib/` | The TypeScript side: the node API client (`nodeApi.ts`), the chain panel's figures (`chain.ts`), accounts and the faucet, the signer worker (`signer/`), amounts, balance tracking and the log of sent transactions. |
| `components/`, `app/` | The Next.js app: the wallet screen (`WalletApp`), its activity rows (`ActivityList`), the status line and chain panel (`ChainPanel`), the copy chips (`Copy`), and the Send and Mint flows. |
| `scripts/` | `build-signer.sh` builds `signer/` into `signer-pkg/` and `public/signer/`; `vercel-build.sh` is Vercel's build. |

## Run it locally

Needs the repository's Rust toolchain with the WebAssembly target, wasm-pack, Node 22 or later
and pnpm 9:

```bash
rustup target add wasm32-unknown-unknown
```

```bash
pnpm install
```

```bash
NEXT_PUBLIC_SPQ_RPC_URL=http://127.0.0.1:9545/v0 pnpm dev
```

`pnpm dev` builds the signer, then serves the wallet on http://localhost:3000. It needs a node
that serves the API at that URL, such as a devnet from the repository root, whose 256 funded
accounts leave 244 to 255 to people:

```bash
API_PORT=9545 WALLET_ACCOUNTS=244 scripts/devnet.sh 1
```

| Variable | What | Default |
| --- | --- | --- |
| `NEXT_PUBLIC_SPQ_RPC_URL` | The node API's URL, which the browser calls | `http://127.0.0.1:9545/v0` |
| `NEXT_PUBLIC_FAUCET_INDEX` | The funded account Mint pays from, one of the last twelve; another is ignored | the last funded account |
| `NEXT_PUBLIC_NETWORK_LABEL` | The devnet's name in the top bar | `devnet` |
| `NEXT_PUBLIC_FUNDED_ACCOUNTS` | How many accounts the devnet funds, when the node does not say | `512`, as on dev-01 |
| `NEXT_PUBLIC_SCHEME` | The scheme to sign with, when the node does not say | `SLH-BLAKE2s-128s` |

## Test it

```bash
cd signer && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked
```

```bash
pnpm run build:signer && pnpm run typecheck && pnpm test && pnpm exec next build --webpack
```

The TypeScript tests load the built signer in Node, so they need `pnpm run build:signer` first.
The build uses webpack: Turbopack's production build copies the signer worker's TypeScript as a
raw file instead of bundling it, and the page then has no signer. CI runs all of this
(`.github/workflows/demo-wallet.yml`) when anything here changes.

## Deploy on Vercel

A Vercel project with Root Directory `devtools/demo-wallet` and the variables above. The site is
static (`output: "export"`). `vercel.json` sets pnpm and `scripts/vercel-build.sh`, which installs
Rust and wasm-pack before the build, since Vercel's image has neither.
