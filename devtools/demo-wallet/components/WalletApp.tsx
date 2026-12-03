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
import { type ActivityItem, activityOf } from "@/lib/activity";
import { formatAmount, formatDelta } from "@/lib/amounts";
import { type BalanceChange, type BalanceSnapshot, withSnapshot } from "@/lib/balanceHistory";
import { type PeopleAccounts, fundedAccountsSetting, peopleAccounts } from "@/lib/faucet";
import { type AccountState, NodeApi, type NetworkInfo, type Tip, type TxStatus, WALLET_TX_FORMAT } from "@/lib/nodeApi";
import { parseRecipient, shortAddress } from "@/lib/recipient";
import { type SentTransaction, describeSent, isOpen, mergeSentLogs, withSent, withStatuses } from "@/lib/sentLog";
import { SignerClient } from "@/lib/signer/signerClient";
import { globalKey, loadJson, networkKey, saveJson } from "@/lib/storage";
import { timeAgo } from "@/lib/timeAgo";

import { MintSheet } from "./MintSheet";
import { SendSheet } from "./SendSheet";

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
  const [nodeError, setNodeError] = useState<string>();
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
    setSent(loadJson<SentTransaction[]>(storeKey("sent") ?? "", []));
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
    persist("sent", mergeSentLogs(loadJson<SentTransaction[]>(key, []), sent));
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
        if (!cancelled) setActive(next);
      } catch (error) {
        if (!cancelled) setNodeError(`The signer failed: ${errorText(error)}`);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [signer, network, scheme, choice, ownAccounts]);

  // The poll reads the latest state through a ref, so the interval never sees stale values.
  const latest = useRef({ network, tip, active, watched, sent });
  latest.current = { network, tip, active, watched, sent };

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
          const snapshot = { balance: state.balance, nonce: state.nonce, height: state.tipHeight ?? height };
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
  }, [api, refreshAccounts]);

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
    } catch (error) {
      setNodeError(`Could not make an account: ${errorText(error)}`);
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

  return (
    <>
      <header className="topbar">
        <span className="brand">
          SPQ demo wallet<span className="tag">devnet</span>
        </span>
        <span className="netline">
          <span className={nodeError === undefined && tip !== undefined ? "dot" : "dot bad"} />
          {NETWORK_LABEL}
          {network !== undefined && ` · network ${network.networkId}`}
          {tip !== undefined &&
            ` · block ${tip.height.toLocaleString("en-US")}, ${timeAgo(tip.timestamp * 1000, now)}`}
        </span>
        <span className="spacer" />
        <span className="switch" role="group" aria-label="Mode">
          <button aria-pressed="true">Wallet</button>
          <button aria-pressed="false" disabled title="The bench is not built yet">
            Bench
          </button>
        </span>
        <span className="switch" role="group" aria-label="Theme">
          {(["auto", "light", "dark"] as const).map((option) => (
            <button key={option} aria-pressed={theme === option} onClick={() => setTheme(option)}>
              {option === "auto" ? "Auto" : option === "light" ? "Light" : "Dark"}
            </button>
          ))}
        </span>
      </header>

      <main className="page">
        {nodeError !== undefined && <div className="banner">{nodeError}</div>}
        {network?.txFormat !== undefined && network.txFormat !== WALLET_TX_FORMAT && (
          <div className="banner">
            The node takes the &ldquo;{network.txFormat}&rdquo; transaction format, and this wallet signs &ldquo;
            {WALLET_TX_FORMAT}&rdquo;: the node would refuse what it sends. The wallet needs an update.
          </div>
        )}

        <div className="column main">
          <section className="card">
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
                <div className="balance">{myAccount === undefined ? "…" : formatAmount(myAccount.balance)}</div>
                <div className="small">
                  {myAccount === undefined
                    ? "Reading the account…"
                    : `Base units · nonce ${myAccount.nonce}${myAccount.exists ? "" : " · no record yet"}`}
                </div>
                {myAccount !== undefined && myAccount.balance === "0" && (
                  <p className="note">No tokens yet: mint some from the devnet&apos;s faucet.</p>
                )}
                <div className="actions">
                  <button
                    className="btn primary big"
                    onClick={() => setSheet("send")}
                    disabled={!ready || myAccount === undefined || myAccount.balance === "0"}
                  >
                    Send
                  </button>
                  <button className="btn big" onClick={() => setSheet("receive")}>
                    Receive
                  </button>
                  <button
                    className={myAccount?.balance === "0" ? "btn primary big" : "btn big"}
                    onClick={() => setSheet("mint")}
                    disabled={!ready || myAccount === undefined}
                  >
                    Mint
                  </button>
                </div>
              </>
            )}
          </section>

          {active !== undefined && (
            <section className="card">
              <h2>Activity</h2>
              <Activity me={active} sent={sent} changes={myTracked?.changes ?? []} now={now} />
            </section>
          )}
        </div>

        <div className="column side">
          <section className="card">
            <h2>Watching</h2>
            <WatchList
              watched={watched}
              faucetIndex={people?.faucet}
              tracked={tracked}
              onAdd={addWatch}
              onRemove={(address) => setWatched((previous) => previous.filter((entry) => entry.address !== address))}
            />
          </section>
          <section className="card">
            <h2>About this wallet</h2>
            <p className="small">
              A tool for testing StarknetPQ on a devnet. It signs in your browser with the node&apos;s own code,
              compiled to WebAssembly. Accounts you create keep their key in this browser, so clearing its site data
              loses them. Funded keys come from public seeds: never use any of this for something of value.
            </p>
          </section>
        </div>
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
      <div className="avatar">{props.active?.badge ?? "…"}</div>
      <div>
        <div className="account-name">{props.active?.label ?? "Loading…"}</div>
        <div className="small">
          {props.active === undefined ? (
            "Loading the key…"
          ) : (
            <>
              <span className="mono">{shortAddress(props.active.address)}</span>{" "}
              <CopyButton text={props.active.address} />
            </>
          )}
        </div>
      </div>
      <span className="spacer" />
      <select aria-label="Switch account" value={value} onChange={(event) => choose(event.target.value)} className="btn">
        {options}
      </select>
    </div>
  );
}

function Activity(props: { me: ActiveAccount; sent: SentTransaction[]; changes: BalanceChange[]; now: number }) {
  const items = activityOf(props.me.address, props.sent, props.changes);
  if (items.length === 0) {
    return <p className="empty">Nothing yet. Mints, transfers you send and transfers you receive show here.</p>;
  }
  return (
    <ul className="rows">
      {items.map((item) => (
        <li key={activityKey(item)}>
          <ActivityRow item={item} now={props.now} />
        </li>
      ))}
    </ul>
  );
}

function activityKey(item: ActivityItem): string {
  switch (item.kind) {
    case "sent":
      return `sent-${item.entry.hash}-${item.entry.sentAt}`;
    case "minted":
      return `mint-${item.entry.hash}-${item.entry.sentAt}`;
    case "received":
      return `in-${item.change.height}-${item.change.seenAt}`;
    case "elsewhere":
      return `out-${item.change.height}-${item.change.seenAt}`;
    case "replaced":
      return `re-${item.change.height}-${item.change.seenAt}`;
  }
}

function ActivityRow({ item, now }: { item: ActivityItem; now: number }) {
  switch (item.kind) {
    case "sent":
      return (
        <>
          <div className="what">
            <div>
              Sent to <span className="mono">{shortAddress(item.entry.to)}</span>
            </div>
            <div className="small">
              {describeSent(item.entry)} · {timeAgo(item.entry.sentAt, now)}
            </div>
          </div>
          <div>
            <div className="amount">{`−${formatAmount(item.entry.amount)}`}</div>
            <StatusPill entry={item.entry} done="Sent" />
          </div>
        </>
      );
    case "minted":
      return (
        <>
          <div className="what">
            <div>Minted from the faucet</div>
            <div className="small">
              {describeSent(item.entry)} · {timeAgo(item.entry.sentAt, now)}
            </div>
          </div>
          <div>
            <div className="amount plus">{`+${formatAmount(item.entry.amount)}`}</div>
            <StatusPill entry={item.entry} done="Minted" />
          </div>
        </>
      );
    case "received":
      return (
        <>
          <div className="what">
            <div>Received</div>
            <div className="small">
              In block {item.change.height.toLocaleString("en-US")}
              {item.besideMyTransfer && ", with your transfer, net of its fee"} · {timeAgo(item.change.seenAt, now)}
            </div>
          </div>
          <div className="amount plus">{formatDelta(BigInt(item.amount))}</div>
        </>
      );
    case "elsewhere":
      return (
        <>
          <div className="what">
            <div>Sent from somewhere else</div>
            <div className="small">
              Nonce {item.change.nonceBefore} → {item.change.nonceAfter} in block{" "}
              {item.change.height.toLocaleString("en-US")}. Is someone else using this account?
            </div>
          </div>
          <div className="amount">{formatDelta(BigInt(item.change.delta))}</div>
        </>
      );
    case "replaced":
      return (
        <>
          <div className="what">
            <div>Block {item.change.height.toLocaleString("en-US")} was replaced</div>
            <div className="small">
              Another block at that height changed your balance
              {item.change.nonceAfter === item.change.nonceBefore
                ? ""
                : ` and nonce (${item.change.nonceBefore} → ${item.change.nonceAfter})`}{" "}
              · {timeAgo(item.change.seenAt, now)}
            </div>
          </div>
          <div className="amount">{formatDelta(BigInt(item.change.delta))}</div>
        </>
      );
  }
}

function StatusPill({ entry, done }: { entry: SentTransaction; done: string }) {
  if (entry.answer.kind === "refused") return <span className="pill bad">Refused</span>;
  if (entry.answer.kind === "unconfirmed" && entry.status === undefined) {
    return <span className="pill wait">Unconfirmed</span>;
  }
  if (entry.status?.kind === "included") return <span className="pill now">{done}</span>;
  if (entry.status?.kind === "unknown") return <span className="pill can">Unknown</span>;
  return <span className="pill pool">In pool</span>;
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
        <ul className="rows">
          {props.watched.map((entry) => {
            const info = props.tracked[entry.address];
            const last = info?.changes[0];
            return (
              <li key={entry.address}>
                <div className="what">
                  <div>
                    {entry.index === undefined ? "Address" : `Account ${entry.index}`}{" "}
                    <span className="mono small">{shortAddress(entry.address)}</span>
                  </div>
                  <div className="small">
                    {info?.account === undefined
                      ? "Reading…"
                      : last === undefined
                        ? `Nonce ${info.account.nonce} · no change seen yet`
                        : `${formatDelta(BigInt(last.delta))} in block ${last.height.toLocaleString("en-US")} · nonce ${info.account.nonce}`}
                  </div>
                </div>
                <div>
                  <div className="amount">{info?.account === undefined ? "" : formatAmount(info.account.balance)}</div>
                  <button className="btn link small" onClick={() => props.onRemove(entry.address)}>
                    Remove
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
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
    </>
  );
}

function ReceiveSheet(props: { me: ActiveAccount; onClose: () => void }) {
  return (
    <div className="overlay" role="dialog" aria-modal="true" aria-labelledby="receive-title">
      <div className="sheet">
        <h2 id="receive-title">Receive</h2>
        <div className="step">{props.me.label}</div>
        <p className="mono">{props.me.address}</p>
        <p className="small">Anyone on the devnet can pay this address.</p>
        <div className="sheet-actions">
          <CopyButton text={props.me.address} label="Copy address" />
          <button className="btn primary big" onClick={props.onClose}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}

function CopyButton(props: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      className={props.label === undefined ? "btn link" : "btn big"}
      onClick={() => {
        navigator.clipboard
          .writeText(props.text)
          .then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1_500);
          })
          .catch(() => setCopied(false));
      }}
    >
      {copied ? "Copied" : (props.label ?? "Copy")}
    </button>
  );
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
