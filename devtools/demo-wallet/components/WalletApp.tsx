"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import {
  type AccountChoice,
  type ActiveAccount,
  type OwnAccount,
  mergeOwnAccounts,
  nextOwnLabel,
  randomSeedHex,
} from "@/lib/accounts";
import { activityOf, ownRowHashes } from "@/lib/activity";
import { formatAmount, formatDelta } from "@/lib/amounts";
import { type BalanceChange, type BalanceSnapshot, withSnapshot } from "@/lib/balanceHistory";
import {
  RECEIVED_LOOKUPS,
  changeHeights,
  chainWindow,
  type IncomingLookup,
  heightsToRead,
  inWindow,
  lookupIncoming,
  replacesHeld,
  summarize,
  tipHealth,
  withBlocks,
} from "@/lib/chain";
import { type PeopleAccounts, fundedAccountsSetting, peopleAccounts } from "@/lib/faucet";
import {
  type AccountState,
  type BlockInfo,
  NODE_API_URL,
  NodeApi,
  type NetworkInfo,
  type Tip,
  type TxStatus,
  WALLET_TX_FORMAT,
} from "@/lib/nodeApi";
import { parseRecipient } from "@/lib/recipient";
import { type SentTransaction, isOpen, mergeSentLogs, normalizeSentLog, withSent, withStatuses } from "@/lib/sentLog";
import { SignerClient } from "@/lib/signer/signerClient";
import { globalKey, loadJson, networkKey, saveJson } from "@/lib/storage";

import { ActivityList } from "./ActivityList";
import { ChainPanel, StatusStrip } from "./ChainPanel";
import { CopyChip, CopyFull } from "./Copy";
import { Icon } from "./Icons";
import { MintSheet } from "./MintSheet";
import { SendSheet } from "./SendSheet";

/** The most block reads one refresh runs back to back: one asked during another, or a reorganization's. */
const MAX_BLOCK_READ_ROUNDS = 3;
/** How often the wallet reads the tip, in milliseconds. */
const POLL_MS = 5_000;
/** The devnet's name, which the API does not report. */
const NETWORK_LABEL = process.env.NEXT_PUBLIC_NETWORK_LABEL ?? "devnet";
/** How many accounts the devnet funds, when the node does not say: 512 on dev-01. */
const NUM_FUNDED_ACCOUNTS = fundedAccountsSetting(process.env.NEXT_PUBLIC_FUNDED_ACCOUNTS);
/** The scheme to sign with when the API does not name one: dev-01's. */
const DEFAULT_SCHEME = process.env.NEXT_PUBLIC_SCHEME ?? "SLH-BLAKE2s-128s";

/** An account on the watch list. */
interface Watched {
  address: string;
  /** Its funded index, when it was added by one. */
  index: number | undefined;
}

/** What the wallet knows of one account: its last read and the changes it saw. */
interface Tracked {
  last: BalanceSnapshot | undefined;
  account: AccountState | undefined;
  changes: BalanceChange[];
}

type Theme = "auto" | "light" | "dark";

export function WalletApp() {
  const api = useMemo(() => new NodeApi(), []);
  const [signer, setSigner] = useState<SignerClient>();
  const [network, setNetwork] = useState<NetworkInfo>();
  const [tip, setTip] = useState<Tip>();
  // What the poll last failed with: the node does not answer.
  const [nodeError, setNodeError] = useState<string>();
  // A failure of this browser's own work, such as the signer: the node may be fine.
  const [appError, setAppError] = useState<string>();
  // What the last block read failed with: the chain panel and the senders lookup are stale.
  const [blockError, setBlockError] = useState<string>();
  // Heights a block read found no block at, as after a devnet restart to a shorter chain.
  const [unavailable, setUnavailable] = useState<ReadonlySet<number>>(() => new Set());
  const [ownAccounts, setOwnAccounts] = useState<OwnAccount[]>([]);
  const [choice, setChoice] = useState<AccountChoice>();
  const [active, setActive] = useState<ActiveAccount>();
  const [watched, setWatched] = useState<Watched[]>([]);
  const [tracked, setTracked] = useState<Record<string, Tracked>>({});
  const [sent, setSent] = useState<SentTransaction[]>([]);
  const [sheet, setSheet] = useState<"send" | "receive" | "mint">();
  const [theme, setTheme] = useState<Theme>("auto");
  const [now, setNow] = useState(() => Date.now());
  const [loaded, setLoaded] = useState(false);
  // The blocks the wallet read, by height: the window up to the tip and any read on demand.
  const [held, setHeld] = useState<Map<number, BlockInfo>>(() => new Map());
  const [blockGasLimit, setBlockGasLimit] = useState<number>();
  const [chainOpen, setChainOpen] = useState(false);
  // The block the chain panel shows; `undefined` follows the tip.
  const [selectedHeight, setSelectedHeight] = useState<number>();

  const scheme = network?.scheme || DEFAULT_SCHEME;
  const numFunded = network?.fundedAccounts ?? NUM_FUNDED_ACCOUNTS;
  // Unknown until the node says how many accounts it funds: a range from the fallback could
  // name accounts a smaller devnet does not fund.
  const people = useMemo(
    () => (network === undefined ? undefined : peopleAccounts(network.fundedAccounts ?? NUM_FUNDED_ACCOUNTS)),
    [network],
  );
  const storeKey = useCallback(
    (name: string) =>
      network === undefined ? undefined : networkKey(network.networkId, network.genesisHash ?? scheme, name),
    [network, scheme],
  );

  // The signer worker lives as long as the page.
  useEffect(() => {
    const client = new SignerClient();
    setSigner(client);
    client.blockGasLimit().then(setBlockGasLimit, () => setBlockGasLimit(undefined));
    return () => client.terminate();
  }, []);

  // The clock behind "38 s ago".
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1_000);
    return () => clearInterval(timer);
  }, []);

  // The theme is a per-viewer setting.
  useEffect(() => {
    setTheme(loadJson<Theme>(globalKey("theme"), "auto"));
  }, []);
  useEffect(() => {
    if (theme === "auto") {
      delete document.documentElement.dataset.theme;
    } else {
      document.documentElement.dataset.theme = theme;
    }
    saveJson(globalKey("theme"), theme);
  }, [theme]);

  // What the wallet kept for this network, once it knows the network.
  useEffect(() => {
    const choiceKey = storeKey("choice");
    if (choiceKey === undefined) {
      return;
    }
    setOwnAccounts(loadJson<OwnAccount[]>(storeKey("own-accounts") ?? "", []));
    // A choice made while the network was still being read wins over the stored one.
    setChoice((previous) => previous ?? loadJson<AccountChoice | undefined>(choiceKey, undefined));
    setWatched(loadJson<Watched[]>(storeKey("watched") ?? "", []));
    // A log stored before a transaction could pay several recipients is converted as it loads.
    setSent(normalizeSentLog(loadJson<unknown>(storeKey("sent") ?? "", [])));
    setTracked(loadJson<Record<string, Tracked>>(storeKey("tracked") ?? "", {}));
    setLoaded(true);
  }, [storeKey]);

  // Each value is written when it changes, not with the others. The two that may have no other
  // copy, the accounts made here and the sent log, are merged with what storage holds, so a tab
  // that loaded before another tab added to them never erases what it added.
  const persist = useCallback(
    (name: string, value: unknown) => {
      const key = storeKey(name);
      if (loaded && key !== undefined && value !== undefined) saveJson(key, value);
    },
    [loaded, storeKey],
  );
  useEffect(() => persist("choice", choice), [persist, choice]);
  useEffect(() => persist("watched", watched), [persist, watched]);
  useEffect(() => persist("tracked", tracked), [persist, tracked]);
  useEffect(() => {
    const key = storeKey("own-accounts") ?? "";
    persist("own-accounts", mergeOwnAccounts(loadJson<OwnAccount[]>(key, []), ownAccounts));
  }, [persist, storeKey, ownAccounts]);
  useEffect(() => {
    const key = storeKey("sent") ?? "";
    persist("sent", mergeSentLogs(normalizeSentLog(loadJson<unknown>(key, [])), sent));
  }, [persist, storeKey, sent]);

  // The account the wallet acts as, with its key loaded in the worker.
  useEffect(() => {
    if (signer === undefined || network === undefined || choice === undefined) {
      setActive(undefined);
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        let next: ActiveAccount;
        if (choice.kind === "own") {
          const own = ownAccounts.find((account) => account.address === choice.address);
          if (own === undefined) return;
          const key = { kind: "seed", scheme: own.scheme, seed: own.seed } as const;
          const info = await signer.loadKey(key);
          if (info.address !== own.address) throw new Error(`the stored key of ${own.label} gives another address`);
          next = { label: own.label, badge: `M${own.label.replace(/\D/g, "")}`, address: own.address, key };
        } else {
          const key = { kind: "funded", network: network.networkId, scheme, index: choice.index } as const;
          const info = await signer.loadKey(key);
          next = { label: `Account ${choice.index}`, badge: String(choice.index), address: info.address, key };
        }
        if (!cancelled) {
          setActive(next);
          // The signer works again: an earlier failure no longer holds.
          setAppError(undefined);
        }
      } catch (error) {
        if (!cancelled) setAppError(`The signer failed: ${errorText(error)}`);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [signer, network, scheme, choice, ownAccounts]);

  // The block the chain panel shows: none above the tip, which a devnet restart can bring below
  // a height picked before it; the panel then follows the tip.
  const selection = selectedHeight !== undefined && tip !== undefined && selectedHeight > tip.height ? undefined : selectedHeight;
  useEffect(() => {
    if (tip !== undefined && selectedHeight !== undefined && selectedHeight > tip.height) setSelectedHeight(undefined);
  }, [tip, selectedHeight]);

  // The active account's activity, and the received changes whose senders the wallet looks for:
  // the newest `RECEIVED_LOOKUPS` of the ones Activity shows as received.
  const myChanges = active === undefined ? undefined : tracked[active.address]?.changes;
  const activity = useMemo(
    () => (active === undefined ? [] : activityOf(active.address, sent, myChanges ?? [])),
    [active, sent, myChanges],
  );
  const lookedUpChanges = useMemo(
    () =>
      activity
        .flatMap((item) => (item.kind === "received" ? [item.change] : []))
        .slice(0, RECEIVED_LOOKUPS),
    [activity],
  );

  // The blocks Activity and the chain panel ask for beyond the window: the ones a received
  // change holds, to name who sent it, and the block the panel shows.
  const wantedHeights = useMemo(() => {
    const heights = new Set<number>();
    lookedUpChanges.forEach((change) => changeHeights(change).forEach((height) => heights.add(height)));
    // The panel's block, and its parent for the time between them.
    if (selection !== undefined) {
      heights.add(selection);
      if (selection > 0) heights.add(selection - 1);
    }
    return [...heights];
  }, [lookedUpChanges, selection]);

  // The poll reads the latest state through a ref, so the interval never sees stale values.
  const latest = useRef({ network, tip, active, watched, sent, held, wantedHeights });
  latest.current = { network, tip, active, watched, sent, held, wantedHeights };

  // Block reads run one at a time, so no answer applies over a newer one: a read asked for while
  // one runs runs again after it, from the state as it is then. `heldNow` is the held blocks as
  // the last read left them, which only these reads write, ahead of the next render.
  const readingBlocks = useRef(false);
  const blocksAgain = useRef(false);
  const heldNow = useRef(held);

  // The window's missing or unlinked blocks and the wanted ones, with their bodies; the rest of
  // what the wallet holds is dropped. A failed read leaves them missing, the next tick reads them
  // again, and it never fails the poll: `blockError` shows it.
  const readBlocksOnce = useCallback(
    async (currentTip: Tip) => {
      const blocks = heldNow.current;
      const wanted = latest.current.wantedHeights;
      const heights = new Set(heightsToRead(blocks, currentTip));
      for (const height of wanted) {
        if (height <= currentTip.height && !blocks.has(height)) heights.add(height);
      }
      if (heights.size === 0) {
        // Nothing to read: an error from a read of a height no longer wanted no longer holds.
        setBlockError(undefined);
        return;
      }
      const asked = [...heights];
      try {
        const reads = await api.blocks(asked, true);
        const read = reads.blocks;
        // The heights wanted now, not when this read began: a block picked meanwhile is kept.
        const wantedNow = new Set(latest.current.wantedHeights);
        // And the window around the tip now: a poll may have moved it during the read.
        const tipNow = latest.current.tip ?? currentTip;
        const previous = heldNow.current;
        // After a reorganization, a block kept outside the window may be the old branch's, and
        // nothing links it to the chain: drop those, and the next read takes them again. With one
        // read at a time, a block this read replaces is one an earlier, older read stored.
        const reorganized = replacesHeld(previous, read);
        const next = withBlocks(
          previous,
          read,
          (height) =>
            inWindow(height, tipNow.height) || (wantedNow.has(height) && (!reorganized || read.has(height))),
        );
        heldNow.current = next;
        setHeld(next);
        setUnavailable((before) => {
          const after = new Set([...before].filter((height) => !next.has(height)));
          // Only a height the node answered it has no block at, and that the wallet does not
          // hold: a failed read says nothing of the block, and is read again.
          for (const height of reads.missing) if (!next.has(height)) after.add(height);
          return after;
        });
        setBlockError(reads.problem === undefined ? undefined : `Cannot read ${reads.problem}`);
        // Blocks dropped as stale and still wanted are read at once, not at the next tick.
        if (reorganized) blocksAgain.current = true;
      } catch (error) {
        setBlockError(`Cannot read blocks: ${errorText(error)}`);
      }
    },
    [api],
  );

  const refreshBlocks = useCallback(
    async (currentTip: Tip) => {
      if (readingBlocks.current) {
        blocksAgain.current = true;
        return;
      }
      readingBlocks.current = true;
      try {
        let tipToRead = currentTip;
        // At most a few rounds here; a chain that keeps changing under the reads waits for the
        // next poll rather than holding this one up.
        for (let round = 0; round < MAX_BLOCK_READ_ROUNDS; round++) {
          blocksAgain.current = false;
          await readBlocksOnce(tipToRead);
          tipToRead = latest.current.tip ?? tipToRead;
          if (!blocksAgain.current) break;
        }
      } finally {
        readingBlocks.current = false;
      }
    },
    [readBlocksOnce],
  );

  // A block newly wanted, such as one picked in the chain panel, is read at once, not at the
  // next tick.
  useEffect(() => {
    const current = latest.current.tip;
    if (current !== undefined) void refreshBlocks(current);
  }, [wantedHeights, refreshBlocks]);

  const refreshAccounts = useCallback(
    async (height: number) => {
      const { active: current, watched: watchList, sent: log } = latest.current;
      const addresses = [...new Set([current?.address, ...watchList.map((entry) => entry.address)])].filter(
        (address): address is string => address !== undefined,
      );
      const openHashes = log.filter(isOpen).map((entry) => entry.hash);
      const [accounts, statuses] = await Promise.all([
        addresses.length > 0 ? api.accounts(addresses) : Promise.resolve(new Map<string, AccountState | Error>()),
        openHashes.length > 0 ? api.statuses(openHashes) : Promise.resolve(new Map<string, TxStatus>()),
      ]);
      const seenAt = Date.now();
      setTracked((previous) => {
        const next = { ...previous };
        for (const [address, state] of accounts) {
          if (state instanceof Error) continue;
          const snapshot = {
            balance: state.balance,
            nonce: state.nonce,
            height: state.tipHeight ?? height,
            ...(state.tipHash === undefined ? {} : { hash: state.tipHash }),
          };
          next[address] = { ...withSnapshot(next[address], snapshot, seenAt), account: state };
        }
        return next;
      });
      if (statuses.size > 0) {
        setSent((previous) => withStatuses(previous, statuses));
      }
    },
    [api],
  );

  // Every read behind the tracked balances and statuses goes through the poll, one at a time, so
  // those reads never overlap and the last one applied is the newest. (The sheets read the node
  // for their own forms; they write none of this state.) The accounts are read again until a read succeeds at the
  // current tip, not only when the tip moves, and at once when a new account or watch entry
  // asks for it: `readRequests` counts those asks, `readRequestsServed` the ones a read covered.
  const polling = useRef(false);
  const refreshedTip = useRef<string | undefined>(undefined);
  const readRequests = useRef(0);
  const readRequestsServed = useRef(0);
  const poll = useCallback(async () => {
    if (polling.current) return;
    polling.current = true;
    try {
      let readAgain = true;
      while (readAgain) {
        readAgain = false;
        if (latest.current.network === undefined) {
          setNetwork(await api.network());
        }
        const nextTip = await api.tip();
        if (nextTip.hash !== latest.current.tip?.hash) {
          setTip(nextTip);
        }
        // Not awaited: balances, nonces and Send do not wait on block reads. It never rejects;
        // its errors go to `blockError`.
        void refreshBlocks(nextTip);
        const requests = readRequests.current;
        if (nextTip.hash !== refreshedTip.current || requests !== readRequestsServed.current) {
          await refreshAccounts(nextTip.height);
          refreshedTip.current = nextTip.hash;
          readRequestsServed.current = requests;
          // An ask made during this read is served now, not at the next tick.
          readAgain = readRequests.current !== requests;
        }
      }
      setNodeError(undefined);
    } catch (error) {
      setNodeError(`Cannot read the node: ${errorText(error)}`);
    } finally {
      polling.current = false;
    }
  }, [api, refreshAccounts, refreshBlocks]);

  useEffect(() => {
    void poll();
    const timer = setInterval(() => void poll(), POLL_MS);
    return () => clearInterval(timer);
  }, [poll]);

  // A new account or a new watch entry is read at once, not at the next block. Through the
  // poll, so its errors show like any other read's, and a failed read is tried again next tick.
  useEffect(() => {
    readRequests.current += 1;
    void poll();
  }, [active?.address, watched.length, poll]);

  const myTracked = active === undefined ? undefined : tracked[active.address];
  const myAccount = myTracked?.account;
  const openFromMe = sent.find(
    (entry) => active !== undefined && entry.kind === "transfer" && entry.from === active.address && isOpen(entry),
  );

  async function createAccount() {
    if (signer === undefined) return;
    try {
      const seed = randomSeedHex(await signer.seedLength(scheme));
      const info = await signer.loadKey({ kind: "seed", scheme, seed });
      // The label is given in the update below, from the list as it is then.
      const account: Omit<OwnAccount, "label"> = {
        scheme,
        seed,
        address: info.address,
        createdAt: Date.now(),
      };
      setOwnAccounts((previous) => {
        const label = nextOwnLabel(previous);
        return [...previous, { ...account, label }];
      });
      setChoice({ kind: "own", address: account.address });
      setAppError(undefined);
    } catch (error) {
      setAppError(`Could not make an account: ${errorText(error)}`);
    }
  }

  async function addWatch(input: string): Promise<string | undefined> {
    const parsed = parseRecipient(input, numFunded);
    if (parsed.kind === "invalid") return parsed.reason;
    if (parsed.kind === "address") {
      setWatched((previous) =>
        previous.some((entry) => entry.address === parsed.address)
          ? previous
          : [...previous, { address: parsed.address, index: undefined }],
      );
      return undefined;
    }
    if (signer === undefined || network === undefined) return "The signer is not ready yet.";
    let key: { address: string };
    try {
      key = await signer.loadKey({ kind: "funded", network: network.networkId, scheme, index: parsed.index });
    } catch (error) {
      return `Could not derive account ${parsed.index}: ${errorText(error)}`;
    }
    // The list as it is now, not as it was before the key was derived.
    setWatched((previous) =>
      previous.some((entry) => entry.address === key.address)
        ? previous
        : [...previous, { address: key.address, index: parsed.index }],
    );
    return undefined;
  }

  const ready = signer !== undefined && network !== undefined && tip !== undefined;
  const windowBlocks = useMemo(() => (tip === undefined ? [] : chainWindow(held, tip)), [held, tip]);
  const summary = useMemo(() => summarize(windowBlocks, blockGasLimit), [windowBlocks, blockGasLimit]);
  const health = tipHealth(tip?.timestamp, now, network?.blockIntervalSecs, nodeError === undefined);
  const myHashes = useMemo(() => new Set(sent.map((entry) => entry.hash)), [sent]);
  // The transactions Activity already shows as the active account's own rows: what it sent, and
  // its mints. A transfer into it from another account of this browser is still received.
  const ownRows = useMemo(() => (active === undefined ? new Set<string>() : ownRowHashes(sent, active.address)), [sent, active]);
  const ownAddresses = useMemo(
    () => new Set([...ownAccounts.map((account) => account.address), ...(active === undefined ? [] : [active.address])]),
    [ownAccounts, active],
  );
  const lookedUp = useMemo(
    () => new Set(lookedUpChanges.map((change) => `${change.height}:${change.seenAt}`)),
    [lookedUpChanges],
  );
  const incoming = (change: BalanceChange): IncomingLookup => {
    if (active === undefined || !lookedUp.has(`${change.height}:${change.seenAt}`)) return "too old";
    // Until the first tip read, a change the wallet will look up is still being read.
    if (tip === undefined) return "reading";
    return lookupIncoming(change, held, tip.height, unavailable, active.address, ownRows);
  };
  const openBlock = (height: number) => {
    setSelectedHeight(height);
    setChainOpen(true);
    globalThis.scrollTo?.({ top: 0, behavior: "smooth" });
  };
  const lastChange = myTracked?.changes[0];
  const shownWatched = watched.filter((entry) => !ownAddresses.has(entry.address));

  return (
    <>
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <span className="brand-mark" aria-hidden="true">
              PQ
            </span>
            <span className="brand-name">Demo wallet</span>
            <span className="pill wait">{NETWORK_LABEL}</span>
          </div>
          <StatusStrip
            health={health}
            networkId={network?.networkId}
            tip={tip}
            now={now}
            summary={summary}
            window={windowBlocks}
            open={chainOpen}
            onToggle={() => setChainOpen((open) => !open)}
          />
          <span className="spacer" />
          <span className="seg" role="group" aria-label="Mode">
            <button aria-pressed="true">Wallet</button>
            <button aria-pressed="false" disabled title="The bench is not built yet">
              Bench
            </button>
          </span>
          <span className="seg" role="group" aria-label="Theme">
            {(["auto", "light", "dark"] as const).map((option) => (
              <button key={option} aria-pressed={theme === option} onClick={() => setTheme(option)}>
                {option === "auto" ? "Auto" : option === "light" ? "Light" : "Dark"}
              </button>
            ))}
          </span>
        </div>
        {chainOpen && (
          <ChainPanel
            tip={tip}
            now={now}
            summary={summary}
            window={windowBlocks}
            held={held}
            targetSecs={network?.blockIntervalSecs}
            blockGasLimit={blockGasLimit}
            selectedHeight={selection}
            onSelect={setSelectedHeight}
            me={active?.address}
            myHashes={myHashes}
          />
        )}
      </header>

      <main className="page">
        {nodeError !== undefined && <div className="banner">{nodeError}</div>}
        {appError !== undefined && <div className="banner">{appError}</div>}
        {blockError !== undefined && nodeError === undefined && <div className="banner">{blockError}</div>}
        {network?.txFormat !== undefined && network.txFormat !== WALLET_TX_FORMAT && (
          <div className="banner">
            The node takes the &ldquo;{network.txFormat}&rdquo; transaction format, and this wallet signs &ldquo;
            {WALLET_TX_FORMAT}&rdquo;: the node would refuse what it sends. The wallet needs an update.
          </div>
        )}

        <div className="column main">
          <section className="card" aria-label="Account">
            <AccountChooser
              ownAccounts={ownAccounts}
              people={people}
              choice={choice}
              active={active}
              canCreate={signer !== undefined && network !== undefined}
              onCreate={() => void createAccount()}
              onChoose={setChoice}
            />
            {active !== undefined && (
              <>
                <div className="balance-block">
                  <span className="label large">
                    Balance
                  </span>
                  <div className="balance-line">
                    <span className="balance">{myAccount === undefined ? "…" : formatAmount(myAccount.balance)}</span>
                    <span className="units">units</span>
                  </div>
                  <span className="label large">
                    {myAccount === undefined ? (
                      "Reading the account…"
                    ) : (
                      <>
                        Nonce {myAccount.nonce}
                        {myAccount.exists ? "" : " · no record yet"}
                        {lastChange !== undefined && (
                          <>
                            {" · last change "}
                            <span className="num" style={{ color: "var(--fg2)" }}>
                              {formatDelta(BigInt(lastChange.delta))}
                            </span>
                            {` in block ${lastChange.height.toLocaleString("en-US")}`}
                          </>
                        )}
                        {` · ${myAccount.poolTx === undefined ? "nothing" : "1 transaction"} in the pool`}
                      </>
                    )}
                  </span>
                </div>
                {myAccount !== undefined && myAccount.balance === "0" && (
                  <p className="note" style={{ marginTop: 16, marginBottom: 0 }}>
                    No tokens yet: mint some from the devnet&apos;s faucet.
                  </p>
                )}
                <div className="actions">
                  <button
                    className="btn primary"
                    onClick={() => setSheet("send")}
                    disabled={!ready || myAccount === undefined || myAccount.balance === "0"}
                  >
                    <Icon name="out" />
                    Send
                  </button>
                  <button className="btn" onClick={() => setSheet("receive")}>
                    <Icon name="in" />
                    Receive
                  </button>
                  <button
                    className={myAccount?.balance === "0" ? "btn primary" : "btn"}
                    onClick={() => setSheet("mint")}
                    disabled={!ready || myAccount === undefined}
                  >
                    <Icon name="plus" />
                    Mint
                  </button>
                </div>
              </>
            )}
          </section>

          {active !== undefined && (
            <ActivityList
              items={activity}
              senderNonce={myAccount?.nonce}
              tipHeight={tip?.height}
              now={now}
              incoming={incoming}
              onOpenBlock={openBlock}
            />
          )}
        </div>

        <aside className="column side">
          <section className="card" aria-label="Watching">
            <div className="card-head">
              <h2>Watching</h2>
              <span className="label">
                {shownWatched.length} {shownWatched.length === 1 ? "account" : "accounts"}
              </span>
            </div>
            <WatchList
              watched={shownWatched}
              faucetIndex={people?.faucet}
              tracked={tracked}
              onAdd={addWatch}
              onRemove={(address) => setWatched((previous) => previous.filter((entry) => entry.address !== address))}
            />
          </section>

          <section className="card" aria-label="Node">
            <h2>Node</h2>
            <div className="facts-list">
              <Fact label="Endpoint" value={NODE_API_URL.replace(/^https?:\/\//, "")} />
              <Fact label="Network" value={network === undefined ? "…" : `${network.networkId} · ${NETWORK_LABEL}`} />
              <Fact label="Signature scheme" value={scheme} />
              <Fact
                label="Target block time"
                value={network?.blockIntervalSecs === undefined ? "–" : `${network.blockIntervalSecs} s`}
              />
              <div>
                <span className="label large">
                  Genesis
                </span>
                {network?.genesisHash === undefined ? (
                  <span className="value">–</span>
                ) : (
                  <CopyChip value={network.genesisHash} what="genesis hash" />
                )}
              </div>
              <div>
                <span className="label large">
                  Node commit
                </span>
                {network?.nodeCommit === undefined ? (
                  <span className="value">not reported</span>
                ) : (
                  <CopyChip value={network.nodeCommit} what="node commit" />
                )}
              </div>
            </div>
          </section>

          <p className="footnote">
            For testing StarknetPQ on a devnet. Signing runs in this browser on the node&apos;s own code, compiled to
            WebAssembly. New accounts keep their key in this browser: clearing site data loses them. Funded keys come
            from public seeds, so never use any of this for something of value.
          </p>
        </aside>
      </main>

      {sheet === "send" && active !== undefined && myAccount !== undefined && tip !== undefined && signer !== undefined && network !== undefined && (
        <SendSheet
          api={api}
          signer={signer}
          networkId={network.networkId}
          scheme={scheme}
          numFundedAccounts={numFunded}
          me={active}
          myAccount={myAccount}
          nextBasePrice={tip.nextBasePrice}
          blockedReason={
            openFromMe === undefined
              ? undefined
              : "Your last transfer is still waiting for a block. The pool holds one transaction per account, so send the next one once it is in."
          }
          onClose={() => setSheet(undefined)}
          onSent={(entry) => setSent((previous) => withSent(previous, entry))}
        />
      )}

      {sheet === "mint" && active !== undefined && signer !== undefined && network !== undefined && people !== undefined && (
        <MintSheet
          api={api}
          signer={signer}
          networkId={network.networkId}
          scheme={scheme}
          faucetIndex={people.faucet}
          blockIntervalSecs={network.blockIntervalSecs}
          me={active}
          meExists={myAccount?.exists ?? false}
          onClose={() => setSheet(undefined)}
          onMinted={(entry) => setSent((previous) => withSent(previous, entry))}
        />
      )}

      {sheet === "receive" && active !== undefined && <ReceiveSheet me={active} onClose={() => setSheet(undefined)} />}
    </>
  );
}

function Fact(props: { label: string; value: string }) {
  return (
    <div>
      <span className="label large">
        {props.label}
      </span>
      <span className="value num">{props.value}</span>
    </div>
  );
}

function AccountChooser(props: {
  ownAccounts: OwnAccount[];
  /** The funded accounts left to people, which a person may pick; `undefined` until the node says. */
  people: PeopleAccounts | undefined;
  choice: AccountChoice | undefined;
  active: ActiveAccount | undefined;
  canCreate: boolean;
  onCreate: () => void;
  onChoose: (choice: AccountChoice) => void;
}) {
  const choose = (value: string) => {
    if (value === "new") {
      props.onCreate();
    } else if (value.startsWith("own:")) {
      props.onChoose({ kind: "own", address: value.slice(4) });
    } else if (value.startsWith("funded:")) {
      props.onChoose({ kind: "funded", index: Number(value.slice(7)) });
    }
  };
  const options = (
    <>
      {props.ownAccounts.length > 0 && (
        <optgroup label="Made in this browser">
          {props.ownAccounts.map((account) => (
            <option key={account.address} value={`own:${account.address}`}>
              {account.label}
            </option>
          ))}
        </optgroup>
      )}
      {props.people !== undefined && (
        <optgroup label={`Funded at genesis (${props.people.first} to ${props.people.last}, not the faucet)`}>
          {props.people.pickable.map((index) => (
            <option key={index} value={`funded:${index}`}>
              Account {index}
            </option>
          ))}
        </optgroup>
      )}
      <option value="new">New account</option>
    </>
  );

  if (props.choice === undefined) {
    return (
      <div className="chooser">
        <h2>Start with an account</h2>
        <p className="small">
          A new key, made and kept in this browser. It starts empty: mint tokens into it from the devnet&apos;s faucet.
        </p>
        <div className="actions">
          <button className="btn primary big" onClick={props.onCreate} disabled={!props.canCreate}>
            Create an account
          </button>
        </div>
        <div className="field" style={{ marginTop: 20 }}>
          <label htmlFor="account-pick">Or use an account funded at genesis</label>
          <select
            id="account-pick"
            defaultValue=""
            disabled={props.people === undefined}
            onChange={(event) => choose(event.target.value)}
          >
            <option value="" disabled>
              {props.people === undefined
                ? "Reading the node…"
                : `Account ${props.people.first} to ${props.people.last}`}
            </option>
            {options}
          </select>
          <span className="hint">
            Pick one nobody else on the team uses: two people on one account race each other&apos;s nonces.
          </span>
        </div>
      </div>
    );
  }
  const value = props.choice.kind === "own" ? `own:${props.choice.address}` : `funded:${props.choice.index}`;
  return (
    <div className="account">
      <div className="avatar" aria-hidden="true">
        {props.active?.badge ?? "…"}
      </div>
      <div className="account-id">
        <div className="account-name">{props.active?.label ?? "Loading…"}</div>
        {props.active === undefined ? (
          <span className="label">Loading the key…</span>
        ) : (
          <CopyChip value={props.active.address} what="my address" />
        )}
      </div>
      <span className="spacer" />
      <select aria-label="Switch account" value={value} onChange={(event) => choose(event.target.value)} className="account-switch">
        {options}
      </select>
    </div>
  );
}

function WatchList(props: {
  watched: Watched[];
  /** The faucet's funded index, the example in the input; `undefined` until the node says. */
  faucetIndex: number | undefined;
  tracked: Record<string, Tracked>;
  onAdd: (input: string) => Promise<string | undefined>;
  onRemove: (address: string) => void;
}) {
  const [input, setInput] = useState("");
  const [error, setError] = useState<string>();
  async function add() {
    const problem = await props.onAdd(input);
    setError(problem);
    if (problem === undefined) setInput("");
  }
  return (
    <>
      {props.watched.length === 0 ? (
        <p className="empty">Watch any account to see its balance change, block by block.</p>
      ) : (
        <div>
          {props.watched.map((entry) => {
            const info = props.tracked[entry.address];
            const last = info?.changes[0];
            const name = entry.index === undefined ? "Address" : `Account ${entry.index}`;
            return (
              <div key={entry.address} className="watch-row">
                <span className="watch-avatar" aria-hidden="true">
                  {entry.index === undefined ? "0x" : entry.index}
                </span>
                <div className="row-main">
                  <div className="watch-head">
                    <span style={{ fontWeight: 500 }}>{name}</span>
                    <span className="num" style={{ fontWeight: 600 }}>
                      {info?.account === undefined ? "" : formatAmount(info.account.balance)}
                    </span>
                  </div>
                  <span>
                    <CopyChip value={entry.address} what={`${name} address`} />
                  </span>
                  <span className="label">
                    {info?.account === undefined
                      ? "Reading…"
                      : last === undefined
                        ? `Nonce ${info.account.nonce} · no change seen yet`
                        : `${formatDelta(BigInt(last.delta))} in block ${last.height.toLocaleString("en-US")} · nonce ${info.account.nonce}`}
                  </span>
                </div>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label={`Stop watching ${name}`}
                  onClick={() => props.onRemove(entry.address)}
                >
                  <Icon name="x" size={14} />
                </button>
              </div>
            );
          })}
        </div>
      )}
      <div className="inline">
        <input
          aria-label="Account to watch"
          placeholder={`${props.faucetIndex ?? "An index"}, or an address`}
          value={input}
          onChange={(event) => setInput(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter") void add();
          }}
        />
        <button className="btn" onClick={() => void add()}>
          Watch
        </button>
      </div>
      {error !== undefined && <p className="error">{error}</p>}
      <p className="label" style={{ margin: "8px 0 0" }}>
        Your own accounts are in the account menu.
      </p>
    </>
  );
}

function ReceiveSheet(props: { me: ActiveAccount; onClose: () => void }) {
  return (
    <div className="overlay" role="dialog" aria-modal="true" aria-labelledby="receive-title">
      <div className="sheet">
        <h2 id="receive-title">Receive</h2>
        <div className="step">{props.me.label}</div>
        <CopyFull value={props.me.address} what="my address" />
        <p className="small">Anyone on the devnet can pay this address.</p>
        <div className="sheet-actions">
          <button className="btn primary" onClick={props.onClose}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
