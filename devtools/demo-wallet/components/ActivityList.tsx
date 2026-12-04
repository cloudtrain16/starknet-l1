"use client";

import { type ReactNode, useState } from "react";

import type { ActivityItem } from "@/lib/activity";
import { formatAmount, formatDelta } from "@/lib/amounts";
import type { BalanceChange } from "@/lib/balanceHistory";
import { BLOCKS_PER_LOOKUP, type IncomingLookup, type IncomingTransfer } from "@/lib/chain";
import { type SentPill, type SentTransaction, recipientsOf, sentState } from "@/lib/sentLog";
import { timeAgo } from "@/lib/timeAgo";

import { CopyChip, CopyFull } from "./Copy";
import { Icon, type IconName } from "./Icons";

type Filter = "all" | "sent" | "received" | "mint";


const FILTERS: { key: Filter; label: string }[] = [
  { key: "all", label: "All" },
  { key: "sent", label: "Sent" },
  { key: "received", label: "Received" },
  { key: "mint", label: "Mints" },
];

const PILL_CLASS: Record<SentPill, string> = {
  Included: "now",
  Pending: "pool",
  Waiting: "wait",
  Unconfirmed: "wait",
  Replaced: "can",
  Unknown: "can",
  Refused: "bad",
};

interface ActivityListProps {
  items: ActivityItem[];
  /** The account's nonce as last read; `undefined` before the first read. */
  senderNonce: number | undefined;
  /** The tip's height, for how deep a block is. */
  tipHeight: number | undefined;
  now: number;
  /**
   * The transfers into the account in a change's blocks, found in their bodies; "reading" until
   * those blocks are read, "too old" for a change older than the blocks the wallet reads.
   */
  incoming: (change: BalanceChange) => IncomingLookup;
  /** Opens the chain panel at block `height`. */
  onOpenBlock: (height: number) => void;
}

/** The account's activity: one row per transaction or change, each with its details. */
export function ActivityList(props: ActivityListProps) {
  const [filter, setFilter] = useState<Filter>("all");
  const [expanded, setExpanded] = useState<string>();
  const shown = props.items.filter((item) => matches(item, filter));
  return (
    <section className="card activity" aria-label="Activity">
      <div className="card-head">
        <h2>Activity</h2>
        <div className="seg" role="group" aria-label="Show">
          {FILTERS.map((option) => (
            <button key={option.key} aria-pressed={filter === option.key} onClick={() => setFilter(option.key)}>
              {option.label}
            </button>
          ))}
        </div>
      </div>
      {shown.length === 0 ? (
        <p className="empty">
          {props.items.length === 0
            ? "Nothing yet. Mints, transfers you send and transfers you receive show here."
            : "Nothing of this kind yet."}
        </p>
      ) : (
        <ul className="rows">
          {shown.map((item) => {
            const key = activityKey(item);
            return (
              <li key={key}>
                <Row
                  item={item}
                  {...props}
                  expanded={expanded === key}
                  onToggle={() => setExpanded((open) => (open === key ? undefined : key))}
                />
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

function matches(item: ActivityItem, filter: Filter): boolean {
  switch (filter) {
    case "all":
      return true;
    case "sent":
      return item.kind === "sent" || item.kind === "elsewhere";
    case "received":
      return item.kind === "received";
    case "mint":
      return item.kind === "minted";
  }
}

function activityKey(item: ActivityItem): string {
  switch (item.kind) {
    case "sent":
      return `sent-${item.entry.hash}`;
    case "minted":
      return `mint-${item.entry.hash}`;
    case "received":
      return `in-${item.change.height}-${item.change.seenAt}`;
    case "elsewhere":
      return `out-${item.change.height}-${item.change.seenAt}`;
    case "replaced":
      return `re-${item.change.height}-${item.change.seenAt}`;
  }
}

/** What one row shows, whatever its kind. */
interface RowView {
  icon: IconName;
  tone: "out" | "in" | "mint" | "pending" | "replaced" | "refused";
  title: string;
  party: { value: string; what: string } | undefined;
  /** How many more distinct counterparties than the chip shows. */
  more: number;
  hash: string | undefined;
  where: string;
  at: number;
  amount: string;
  amountClass: string;
  pill: string;
  pillClass: string;
  note: string | undefined;
  details: ReactNode;
}

function Row(
  props: ActivityListProps & { item: ActivityItem; expanded: boolean; onToggle: () => void },
) {
  const view = rowView(props);
  return (
    <>
      <div className="row-grid">
        <span className={`kind-icon ${view.tone}`} aria-hidden="true">
          <Icon name={view.icon} />
        </span>
        <div className="row-main">
          <div className="row-title">
            <span>{view.title}</span>
            {view.party !== undefined && <CopyChip value={view.party.value} what={view.party.what} />}
            {view.more > 0 && <span className="label">+{view.more} more</span>}
          </div>
          <div className="row-meta label">
            {view.hash !== undefined && (
              <>
                <span>Tx</span>
                <CopyChip value={view.hash} what="transaction hash" plain />
                <span>·</span>
              </>
            )}
            <span>
              {view.where} · {timeAgo(view.at, props.now)}
            </span>
          </div>
        </div>
        <div className="row-end">
          <span className={`amount ${view.amountClass}`}>{view.amount}</span>
          <span className={`pill ${view.pillClass}`}>{view.pill}</span>
        </div>
        <button
          type="button"
          className="icon-btn"
          aria-expanded={props.expanded}
          aria-label={props.expanded ? "Hide details" : "Show details"}
          onClick={props.onToggle}
        >
          <Icon name="down" className={props.expanded ? "chevron open" : "chevron"} />
        </button>
      </div>
      {props.expanded && (
        <div className="details">
          {view.note !== undefined && <div className="note-text">{view.note}</div>}
          {view.details}
        </div>
      )}
    </>
  );
}

function rowView(props: ActivityListProps & { item: ActivityItem }): RowView {
  const { item } = props;
  switch (item.kind) {
    case "sent":
    case "minted":
      return sentView(item.entry, item.kind === "minted", props);
    case "received":
      return receivedView(item.change, item.amount, item.besideMyTransfer, props);
    case "elsewhere":
      return {
        icon: "out",
        tone: "out",
        title: "Sent from somewhere else",
        party: undefined,
        more: 0,
        hash: undefined,
        where: blockWhere(item.change.height),
        at: item.change.seenAt,
        amount: formatDelta(BigInt(item.change.delta)),
        amountClass: "",
        pill: "Included",
        pillClass: "now",
        note: `The nonce went from ${item.change.nonceBefore} to ${item.change.nonceAfter} without a transfer this browser sent. Is someone else using this account?`,
        details: <BlockCell height={item.change.height} {...props} />,
      };
    case "replaced":
      return {
        icon: "undo",
        tone: "replaced",
        title: `Block ${item.change.height.toLocaleString("en-US")} was replaced`,
        party: undefined,
        more: 0,
        hash: undefined,
        where: "another block at its height",
        at: item.change.seenAt,
        amount: formatDelta(BigInt(item.change.delta)),
        amountClass: "",
        pill: "Replaced",
        pillClass: "can",
        note: `Another block at that height changed the balance${
          item.change.nonceAfter === item.change.nonceBefore
            ? ""
            : ` and the nonce (${item.change.nonceBefore} → ${item.change.nonceAfter})`
        }. Balances alone cannot tell what each block held.`,
        details: undefined,
      };
  }
}

function sentView(entry: SentTransaction, mint: boolean, props: ActivityListProps): RowView {
  // A mint's sender is the faucet, whose nonce the wallet does not read.
  const state = sentState(entry, mint ? undefined : props.senderNonce);
  const sign = mint ? "+" : "−";
  const void_ = state.pill === "Replaced" || state.pill === "Refused" || state.pill === "Unknown";
  const status = entry.status?.kind === "included" ? entry.status : undefined;
  const recipients = recipientsOf(entry);
  const first = recipients[0] ?? "";
  const whom = recipients.length > 1 ? ` ${recipients.length} accounts` : "";
  return {
    icon: state.pill === "Refused" ? "x" : void_ ? "undo" : state.inFlight ? "clock" : mint ? "plus" : "out",
    tone: state.pill === "Refused" ? "refused" : void_ ? "replaced" : state.inFlight ? "pending" : mint ? "mint" : "out",
    title: mint
      ? state.pill === "Refused"
        ? "Mint refused"
        : void_
          ? "Mint not included"
          : state.inFlight
            ? "Minting from the faucet"
            : "Minted from the faucet"
      : `${state.pill === "Refused" ? "Not sent to" : state.inFlight ? "Sending to" : "Sent to"}${whom}`,
    party: mint ? { value: entry.from, what: "faucet address" } : { value: first, what: "recipient address" },
    more: mint ? 0 : recipients.length - 1,
    hash: entry.hash,
    where: state.where,
    at: entry.sentAt,
    amount: `${sign}${formatAmount(entry.amount)}`,
    amountClass: void_ ? "void" : mint ? "plus" : "",
    pill: state.pill,
    pillClass: PILL_CLASS[state.pill],
    note: state.note,
    details: (
      <>
        <Cell wide label="Transaction">
          <CopyFull value={entry.hash} what="transaction hash" />
        </Cell>
        <Cell wide label={mint ? `From the faucet (${entry.fromLabel.replace(/^Faucet \((.*)\)$/, "$1")})` : "From"}>
          <CopyFull value={entry.from} what={mint ? "faucet address" : "sender address"} />
        </Cell>
        {entry.transfers.length === 1 ? (
          <Cell wide label="To">
            <CopyFull value={first} what="recipient address" />
          </Cell>
        ) : (
          entry.transfers.map((transfer, index) => (
            <Cell
              key={`${transfer.to}-${index}`}
              wide
              label={`Transfer ${index + 1} of ${entry.transfers.length} · ${formatAmount(transfer.amount)}`}
            >
              <CopyFull value={transfer.to} what={`recipient ${index + 1} address`} />
            </Cell>
          ))
        )}
        <Cell label="Nonce">
          <span className="num">{entry.nonce}</span>
        </Cell>
        <Cell label="Fee, at most">
          <span className="num">{formatAmount(entry.maxFee)}</span>
        </Cell>
        {status !== undefined && (
          <Cell label="Block">
            <BlockLink
              height={status.height}
              // From the tip: the wallet stops reading a status once it is included. None past the
              // tip, as after a devnet restart to a shorter chain.
              text={`${status.height.toLocaleString("en-US")} · position ${status.position}${depthText(
                status.height,
                props.tipHeight,
                status.depth,
              )}`}
              onOpenBlock={props.onOpenBlock}
            />
          </Cell>
        )}
        <Cell label="Signed in">
          <span className="num">{(entry.signingMs / 1_000).toFixed(2)} s</span>
        </Cell>
      </>
    ),
  };
}

function receivedView(
  change: BalanceChange,
  amount: string,
  besideMyTransfer: boolean,
  props: ActivityListProps,
): RowView {
  const lookup = props.incoming(change);
  const transfers = Array.isArray(lookup) ? lookup : undefined;
  const senders = new Set(transfers?.map((transfer) => transfer.sender));
  const only = transfers?.length === 1 ? transfers[0] : undefined;
  const oneSender = transfers !== undefined && transfers.length > 0 && senders.size === 1 ? transfers[0]?.sender : undefined;
  const notes: string[] = [];
  switch (lookup) {
    case "reading":
      notes.push("Reading the block for who sent it…");
      break;
    case "too old":
      notes.push("Older than the changes the wallet looks up, so who sent it is not shown.");
      break;
    case "too wide":
      notes.push(
        `It came in one of blocks ${(change.heightBefore + 1).toLocaleString("en-US")} to ${change.height.toLocaleString("en-US")}, while the wallet was not reading this account. The wallet names senders only for a change over at most ${BLOCKS_PER_LOOKUP} blocks.`,
      );
      break;
    case "unavailable":
      notes.push("The chain no longer has its block, as after a devnet restart, so who sent it is not shown.");
      break;
    case "replaced":
      notes.push("A reorganization replaced its block since the wallet saw it, so who sent it is not shown.");
      break;
    case "no bodies":
      notes.push("The node does not hold its block's transactions, so who sent it is not shown.");
      break;
    default:
      if (lookup.length === 0) {
        notes.push("No transfer to this account was found in its block: it may have been replaced since.");
      }
  }
  if (besideMyTransfer) {
    notes.push("This balance change also holds a transfer of yours, so this is the amount received net of its fee.");
  }
  return {
    icon: "in",
    tone: "in",
    title:
      transfers !== undefined && transfers.length > 1
        ? `Received ${transfers.length} transfers${oneSender === undefined ? "" : " from"}`
        : oneSender === undefined
          ? "Received"
          : "Received from",
    party: oneSender === undefined ? undefined : { value: oneSender, what: "sender address" },
    more: 0,
    hash: only?.txHash,
    where: receivedWhere(change, transfers),
    at: change.seenAt,
    amount: formatDelta(BigInt(amount)),
    amountClass: "plus",
    pill: "Included",
    pillClass: "now",
    note: notes.length === 0 ? undefined : notes.join(" "),
    details:
      transfers === undefined || transfers.length === 0 ? (
        <BlockCell height={change.height} {...props} />
      ) : (
        transfers.map((transfer, index) => (
          <TransferCells key={`${transfer.txHash}-${index}`} transfer={transfer} {...props} />
        ))
      ),
  };
}

function TransferCells(props: ActivityListProps & { transfer: IncomingTransfer }) {
  const { transfer } = props;
  return (
    <>
      <Cell wide label="Transaction">
        <CopyFull value={transfer.txHash} what="transaction hash" />
      </Cell>
      <Cell wide label="From">
        <CopyFull value={transfer.sender} what="sender address" />
      </Cell>
      <Cell label="Amount">
        <span className="num">{formatAmount(transfer.amount)}</span>
      </Cell>
      <Cell label="Block">
        <BlockLink
          height={transfer.height}
          text={`${transfer.height.toLocaleString("en-US")} · position ${transfer.position}${depthText(
            transfer.height,
            props.tipHeight,
          )}`}
          onOpenBlock={props.onOpenBlock}
        />
      </Cell>
    </>
  );
}

function BlockCell(props: ActivityListProps & { height: number }) {
  return (
    <Cell label="Block">
      <BlockLink height={props.height} text={props.height.toLocaleString("en-US")} onOpenBlock={props.onOpenBlock} />
    </Cell>
  );
}

function BlockLink(props: { height: number; text: string; onOpenBlock: (height: number) => void }) {
  return (
    <button type="button" className="textlink num" onClick={() => props.onOpenBlock(props.height)}>
      {props.text}
    </button>
  );
}

function Cell(props: { label: string; wide?: boolean; children: ReactNode }) {
  return (
    <div className={props.wide ? "cell wide" : "cell"}>
      <span className="label">{props.label}</span>
      {props.children}
    </div>
  );
}

/**
 * Where a received change happened: the block of the transfers found for it, else its block, or
 * the blocks it may have come in when the wallet read the account across several.
 */
function receivedWhere(change: BalanceChange, transfers: IncomingTransfer[] | undefined): string {
  const heights = [...new Set(transfers?.map((transfer) => transfer.height))];
  if (heights.length === 1 && heights[0] !== undefined) return blockWhere(heights[0]);
  if (heights.length > 1) return `blocks ${heights.map((height) => height.toLocaleString("en-US")).join(", ")}`;
  return change.height - change.heightBefore > 1
    ? `blocks ${(change.heightBefore + 1).toLocaleString("en-US")}–${change.height.toLocaleString("en-US")}`
    : blockWhere(change.height);
}

/**
 * " · N deep" for a block at `height` under a tip at `tipHeight` (1 is the tip), or `fallback`
 * without a tip; nothing for a block above the tip, which the current chain does not have.
 */
function depthText(height: number, tipHeight: number | undefined, fallback?: number): string {
  if (tipHeight === undefined) return fallback === undefined ? "" : ` · ${fallback} deep`;
  return height > tipHeight ? "" : ` · ${tipHeight - height + 1} deep`;
}

function blockWhere(height: number): string {
  return `block ${height.toLocaleString("en-US")}`;
}
