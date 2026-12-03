"use client";

import { formatAmount } from "@/lib/amounts";
import { type ChainSummary, SPARKLINE_BLOCKS, type TipHealth, blockStats, inWindow, touches } from "@/lib/chain";
import type { BlockInfo, Tip } from "@/lib/nodeApi";
import { timeAgo } from "@/lib/timeAgo";

import { CopyChip } from "./Copy";
import { Icon } from "./Icons";

/** How many of a block's transactions the panel lists. */
const LISTED_TXS = 5;

const fmt = (value: number | bigint) => value.toLocaleString("en-US");

/** `count` and `word`, plural unless the count is 1: "1 transaction", "3 transactions". */
function counted(count: number | bigint, word: string): string {
  return `${fmt(count)} ${count === 1 || count === 1n ? word : `${word}s`}`;
}

/** The latest time a JavaScript date can hold, in milliseconds: beyond it a date is invalid. */
const MAX_DATE_MS = 8.64e15;

/** A block's time of day, in UTC; "–" for a timestamp no date can hold. */
function clock(timestampSecs: number): string {
  const ms = timestampSecs * 1_000;
  if (!Number.isFinite(ms) || Math.abs(ms) > MAX_DATE_MS) return "–";
  return `${new Date(ms).toISOString().slice(11, 19)} UTC`;
}

function seconds(value: number | undefined): string {
  return value === undefined ? "–" : `${value.toFixed(1)} s`;
}

/** A share, 0 to 1, as a percentage with the digits a small one needs. */
function percent(share: number): string {
  const value = share * 100;
  return `${value >= 10 ? value.toFixed(0) : value >= 1 ? value.toFixed(1) : value.toFixed(2)}%`;
}

interface StripProps {
  health: TipHealth;
  networkId: number | undefined;
  tip: Tip | undefined;
  now: number;
  summary: ChainSummary;
  /** The window's blocks, lowest first: the sparkline draws the last of them. */
  window: BlockInfo[];
  open: boolean;
  onToggle: () => void;
}

/** The header's status line: a button that opens the chain panel. */
export function StatusStrip(props: StripProps) {
  const { tip, health } = props;
  if (health === "starting") {
    return (
      <button type="button" className="strip" aria-expanded={props.open} aria-controls="chain" onClick={props.onToggle}>
        <span className="dot starting" aria-hidden="true" />
        <span>Connecting to the node…</span>
      </button>
    );
  }
  if (health === "down") {
    return (
      <button type="button" className="strip down" aria-expanded={props.open} aria-controls="chain" onClick={props.onToggle}>
        <span className="dot down" aria-hidden="true" />
        <strong style={{ color: "inherit" }}>No answer from the node</strong>
        {tip !== undefined && (
          <>
            <span className="sep" aria-hidden="true">
              |
            </span>
            <span className="num">
              last block {fmt(tip.height)}, {timeAgo(tip.timestamp * 1_000, props.now)}
            </span>
          </>
        )}
      </button>
    );
  }
  const spark = props.window.slice(-SPARKLINE_BLOCKS);
  const most = Math.max(1, ...spark.map((block) => block.txHashes.length));
  return (
    <button
      type="button"
      className={health === "late" ? "strip late" : "strip"}
      aria-expanded={props.open}
      aria-controls="chain"
      onClick={props.onToggle}
    >
      <span className={health === "late" ? "dot late" : "dot"} aria-hidden="true" />
      <span>Network {props.networkId ?? "…"}</span>
      <span className="sep" aria-hidden="true">
        |
      </span>
      <span>
        Block <strong className="num">{tip === undefined ? "…" : fmt(tip.height)}</strong>
      </span>
      {tip !== undefined && (
        <span className={health === "late" ? "num late-age" : "num"}>{timeAgo(tip.timestamp * 1_000, props.now)}</span>
      )}
      {health === "ok" && props.summary.avgIntervalSecs !== undefined && (
        <>
          <span className="sep" aria-hidden="true">
            |
          </span>
          <span className="num">{seconds(props.summary.avgIntervalSecs)} blocks</span>
          <span className="spark" aria-hidden="true">
            {spark.map((block) => (
              <span key={block.hash} style={{ height: 3 + Math.round((block.txHashes.length / most) * 15) }} />
            ))}
          </span>
        </>
      )}
      <Icon name="down" className={props.open ? "chevron open" : "chevron"} />
    </button>
  );
}

interface PanelProps {
  tip: Tip | undefined;
  now: number;
  summary: ChainSummary;
  window: BlockInfo[];
  /** Every block the wallet holds, by height: the window and any read on demand. */
  held: ReadonlyMap<number, BlockInfo>;
  targetSecs: number | undefined;
  blockGasLimit: number | undefined;
  selectedHeight: number | undefined;
  onSelect: (height: number) => void;
  /** The account the wallet acts as, whose transactions the panel marks. */
  me: string | undefined;
  /** The hashes this browser sent. */
  myHashes: ReadonlySet<string>;
}

/** The chain panel under the header: the window's figures, its blocks, and one block in detail. */
export function ChainPanel(props: PanelProps) {
  const { tip, summary } = props;
  const selectedHeight = props.selectedHeight ?? tip?.height;
  // Within the window's heights only the window's block, which is on the current chain: while
  // the window is short or empty (as mid-repair of a replaced tip), a held block there may be the
  // old branch's, and the panel waits for the read. Below the window, the held one.
  const selected =
    selectedHeight === undefined || tip === undefined
      ? undefined
      : inWindow(selectedHeight, tip.height)
        ? props.window.find((block) => block.height === selectedHeight)
        : props.held.get(selectedHeight);
  const parent = selectedHeight === undefined ? undefined : props.held.get(selectedHeight - 1);
  const most = Math.max(1, ...props.window.map((block) => block.txHashes.length));
  const mine = (block: BlockInfo) => props.me !== undefined && touches(block, props.me, props.myHashes);
  const n = props.window.length;
  return (
    <section id="chain" className="chain" aria-label="Chain">
      <div className="chain-inner">
        <div className="tiles">
          <Tile
            label="Tip"
            value={tip === undefined ? "…" : fmt(tip.height)}
            sub={tip === undefined ? "" : `${timeAgo(tip.timestamp * 1_000, props.now)} · ${clock(tip.timestamp)}`}
          />
          <Tile
            label="Block time"
            value={seconds(summary.avgIntervalSecs)}
            sub={`average of ${counted(summary.numIntervals, "interval")}${props.targetSecs === undefined ? "" : ` · target ${props.targetSecs} s`}`}
          />
          <Tile
            label="Throughput"
            value={summary.txPerSec === undefined ? "–" : `${summary.txPerSec.toFixed(2)} tx/s`}
            sub={`${counted(summary.txsInSpan, "transaction")} in ${counted(summary.numIntervals, "block")}`}
          />
          <Tile
            label="Block fill"
            value={summary.avgFill === undefined ? "–" : percent(summary.avgFill)}
            sub={
              props.blockGasLimit === undefined
                ? "gas used of the limit, average"
                : `gas used of ${fmt(props.blockGasLimit)}, average`
            }
          />
          <Tile label="Next base price" value={tip === undefined ? "…" : formatAmount(tip.nextBasePrice)} sub="per unit of gas" />
        </div>

        <div className="chain-row">
          <div className="card" style={{ flex: "1 1 380px", minWidth: 0, padding: 16, display: "flex", flexDirection: "column", gap: 12 }}>
            <div className="card-head">
              <h2 className="minor">Transactions per block</h2>
              <span className="label">Last {n} blocks. Pick one to see it.</span>
            </div>
            <div className="bars">
              {props.window.map((block) => (
                <button
                  key={block.hash}
                  type="button"
                  className="barbtn"
                  aria-pressed={block.height === selectedHeight}
                  aria-label={`Block ${fmt(block.height)}, ${counted(block.txHashes.length, "transaction")}${mine(block) ? ", with one of yours" : ""}`}
                  onClick={() => props.onSelect(block.height)}
                >
                  {mine(block) && <span className="mine-dot" aria-hidden="true" />}
                  <span className="count num">{block.txHashes.length}</span>
                  <span className="fill" style={{ height: 6 + Math.round((block.txHashes.length / most) * 64) }} />
                  <span className="height mono">
                    {block.height === selectedHeight || block.height % 5 === 0 ? block.height : ""}
                  </span>
                </button>
              ))}
            </div>
            <div className="legend label">
              <span>
                <span className="swatch" aria-hidden="true" />
                Selected
              </span>
              <span>
                <span className="mine-dot" aria-hidden="true" />
                Holds a transaction of yours
              </span>
              {summary.busiest !== undefined && (
                <span>
                  Busiest: block {fmt(summary.busiest.height)}, {counted(summary.busiest.txHashes.length, "transaction")}
                </span>
              )}
              {summary.longestGap !== undefined && (
                <span>
                  Longest gap: {summary.longestGap.secs} s before block {fmt(summary.longestGap.block.height)}
                </span>
              )}
            </div>
          </div>

          <SelectedBlock
            {...props}
            selectedHeight={selectedHeight}
            selected={selected}
            parent={parent}
            mine={selected !== undefined && mine(selected)}
          />
        </div>

        {selected !== undefined && <BlockTransactions block={selected} me={props.me} myHashes={props.myHashes} />}
      </div>
    </section>
  );
}

function Tile(props: { label: string; value: string; sub: string }) {
  return (
    <div className="card tile">
      <span className="label">{props.label}</span>
      <span className="value num">{props.value}</span>
      <span className="label">{props.sub}</span>
    </div>
  );
}

function SelectedBlock(
  props: PanelProps & {
    selectedHeight: number | undefined;
    selected: BlockInfo | undefined;
    parent: BlockInfo | undefined;
    mine: boolean;
  },
) {
  const { selected, selectedHeight, tip } = props;
  const style = { flex: "2 1 560px", minWidth: 0, padding: 16, display: "flex", flexDirection: "column", gap: 14 } as const;
  if (selectedHeight === undefined) {
    return <div className="card" style={style} />;
  }
  const atFirst = selectedHeight <= 0;
  const atLast = tip === undefined || selectedHeight >= tip.height;
  const head = (
    <div className="card-head" style={{ justifyContent: "flex-start", gap: 8 }}>
      <h2>
        Block <span className="num">{fmt(selectedHeight)}</span>
      </h2>
      {tip !== undefined && selectedHeight === tip.height && <span className="pill now">Tip</span>}
      {props.mine && <span className="pill mine">Yours in it</span>}
      {selected !== undefined && (
        <span className="label">
          {clock(selected.timestamp)} · {timeAgo(selected.timestamp * 1_000, props.now)}
        </span>
      )}
      <span className="spacer" />
      <button type="button" className="icon-btn" disabled={atFirst} aria-label="Previous block" onClick={() => props.onSelect(selectedHeight - 1)}>
        <Icon name="left" />
      </button>
      <button type="button" className="icon-btn" disabled={atLast} aria-label="Next block" onClick={() => props.onSelect(selectedHeight + 1)}>
        <Icon name="right" />
      </button>
    </div>
  );
  if (selected === undefined) {
    return (
      <div className="card" style={style}>
        {head}
        <p className="empty">Reading block {fmt(selectedHeight)}…</p>
      </div>
    );
  }
  const stats = blockStats(selected, props.parent);
  const delta = stats.intervalSecs === undefined || props.targetSecs === undefined ? undefined : stats.intervalSecs - props.targetSecs;
  const fill = props.blockGasLimit === undefined ? undefined : selected.gas / props.blockGasLimit;
  // Not past the tip: a held block above a rewound tip has no depth on the current chain.
  const depth = tip === undefined || selected.height > tip.height ? undefined : tip.height - selected.height + 1;
  return (
    <div className="card" style={style}>
      {head}
      <div className="stats">
        <Stat label="Transactions" value={fmt(stats.txs)} sub={stats.transfers === undefined ? "" : `${fmt(stats.transfers)} transfers`} />
        <Stat label="Senders" value={stats.senders === undefined ? "–" : fmt(stats.senders)} sub="distinct accounts" />
        <Stat
          label="Block time"
          value={stats.intervalSecs === undefined ? "–" : `${stats.intervalSecs} s`}
          sub={
            delta === undefined
              ? "since its parent"
              : delta === 0
                ? "on target"
                : `${delta > 0 ? "+" : "−"}${Math.abs(delta)} s vs ${props.targetSecs} s target`
          }
        />
        <Stat label="Base price" value={formatAmount(selected.basePrice)} sub="per unit of gas" />
        <Stat label="Fees burned" value={fmt(stats.burned)} sub="gas × base price" />
        <Stat label="Value moved" value={stats.valueMoved === undefined ? "–" : fmt(stats.valueMoved)} sub="sum of transfer amounts" />
        <Stat label="Depth" value={depth === undefined ? "–" : fmt(depth)} sub="1 is the tip" />
      </div>
      <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
        <div className="card-head">
          <span className="label">Gas used</span>
          <span className="label num">
            {fmt(selected.gas)}
            {props.blockGasLimit === undefined ? "" : ` of ${fmt(props.blockGasLimit)}`}
            {fill === undefined ? "" : ` · ${percent(fill)}`}
          </span>
        </div>
        <div className="gasbar">
          <div style={{ width: `${Math.min(100, (fill ?? 0) * 100)}%` }} />
        </div>
      </div>
      <div className="ids">
        <div>
          <span className="label">Hash</span>
          <CopyChip value={selected.hash} what="block hash" />
        </div>
        <div>
          <span className="label">Parent</span>
          <CopyChip value={selected.parentHash} what="parent hash" />
        </div>
        <div>
          <span className="label">Producer</span>
          <CopyChip value={selected.rewardAddress} what="producer address" />
        </div>
      </div>
    </div>
  );
}

function Stat(props: { label: string; value: string; sub: string }) {
  return (
    <div className="stat">
      <span className="label">{props.label}</span>
      <span className="value num">{props.value}</span>
      <span className="label">{props.sub}</span>
    </div>
  );
}

function BlockTransactions(props: { block: BlockInfo; me: string | undefined; myHashes: ReadonlySet<string> }) {
  const { block } = props;
  const transactions = block.transactions;
  const total = block.txHashes.length;
  // Yours first, then the block's order.
  const yours = (hash: string, sender: string, recipients: string[]) =>
    // Only with an account active, as the block's marker: the sent log covers every account.
    props.me !== undefined && (props.myHashes.has(hash) || sender === props.me || recipients.includes(props.me));
  const listed =
    transactions === undefined
      ? []
      : [...transactions]
          .map((tx, position) => ({ tx, position, mine: yours(tx.hash, tx.sender, tx.transfers.map((t) => t.recipient)) }))
          .sort((first, second) => Number(second.mine) - Number(first.mine) || first.position - second.position)
          .slice(0, LISTED_TXS);
  return (
    <div className="card" style={{ padding: 16, display: "flex", flexDirection: "column", gap: 8 }}>
      <div className="card-head">
        <h2 className="minor">
          Transactions in block <span className="num">{fmt(block.height)}</span>
        </h2>
        <span className="label">
          {total > LISTED_TXS ? `${fmt(total)} in all, showing ${LISTED_TXS}, yours first` : `${fmt(total)} in all`}
        </span>
      </div>
      {total === 0 ? (
        <p className="empty">No transactions: a block with only its reward.</p>
      ) : transactions === undefined ? (
        <p className="empty">The node does not hold this block&apos;s bodies.</p>
      ) : (
        <div className="txtable">
          <div className="txtable-inner">
            <div className="txrow label">
              <span>Transaction</span>
              <span>From → to</span>
              <span className="right">Transfers</span>
              <span className="right">Amount</span>
            </div>
            {listed.map(({ tx, mine }) => {
              const first = tx.transfers[0];
              const amount = tx.transfers.reduce((sum, transfer) => sum + BigInt(transfer.amount), 0n);
              return (
                <div key={tx.hash} className={mine ? "txrow mine" : "txrow"}>
                  <CopyChip value={tx.hash} what="transaction hash" />
                  <span className="party">
                    <CopyChip value={tx.sender} what="sender address" />
                    <span aria-hidden="true" className="label">
                      →
                    </span>
                    {first !== undefined && <CopyChip value={first.recipient} what="recipient address" />}
                    {tx.transfers.length > 1 && <span className="label">+{tx.transfers.length - 1} more</span>}
                    {mine && <span className="pill mine">Yours</span>}
                  </span>
                  <span className="right num">{tx.transfers.length}</span>
                  <span className="right num" style={{ fontWeight: 600 }}>
                    {fmt(amount)}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
