/**
 * What the chain panel shows, from blocks read with spq_getBlock: the last blocks up to the tip,
 * their pace and fill, one block's figures, and the transfers into an account.
 */

import type { BlockInfo } from "./nodeApi";

/** How many blocks, up to the tip, the chain panel shows. */
export const CHAIN_WINDOW = 20;

/** How many of those the status strip's sparkline shows. */
export const SPARKLINE_BLOCKS = 12;

/** A tip older than this many block intervals is late. */
export const LATE_INTERVALS = 3;

/** Whether `height` is in the window of `size` blocks ending at the tip of height `tipHeight`. */
export function inWindow(height: number, tipHeight: number, size: number = CHAIN_WINDOW): boolean {
  return height >= 0 && height <= tipHeight && height > tipHeight - size;
}

/**
 * The blocks of `held` from the tip down that form one chain, each the parent of the next, at
 * most `size` of them, lowest first. It stops below the first height `held` lacks or whose block
 * is not the parent of the one above, as after a reorganization: the poll reads those again.
 */
export function chainWindow(
  held: ReadonlyMap<number, BlockInfo>,
  tip: { hash: string; height: number },
  size: number = CHAIN_WINDOW,
): BlockInfo[] {
  const window: BlockInfo[] = [];
  let expectedHash = tip.hash;
  for (let height = tip.height; inWindow(height, tip.height, size); height--) {
    const block = held.get(height);
    if (block === undefined || block.hash !== expectedHash) {
      break;
    }
    window.push(block);
    expectedHash = block.parentHash;
  }
  return window.reverse();
}

/**
 * The heights of the window ending at `tip` to read, highest first: a height `held` lacks, and
 * one whose block is not the parent named by the block above it (the tip's own hash at the top).
 * Such a block shows a reorganization, and every held block below it in the window may be the
 * old branch's too, so those are read in the same batch. Below a gap, as at a new tip, the parent
 * is not known yet and a held block is kept until the read shows whether it links: at a new tip
 * this is just the tip.
 */
export function heightsToRead(
  held: ReadonlyMap<number, BlockInfo>,
  tip: { hash: string; height: number },
  size: number = CHAIN_WINDOW,
): number[] {
  const heights: number[] = [];
  let expectedHash: string | undefined = tip.hash;
  let reorganized = false;
  for (let height = tip.height; inWindow(height, tip.height, size); height--) {
    const block = held.get(height);
    if (block !== undefined && expectedHash !== undefined && block.hash !== expectedHash) reorganized = true;
    if (reorganized || block === undefined || (expectedHash !== undefined && block.hash !== expectedHash)) {
      heights.push(height);
      expectedHash = undefined;
    } else {
      expectedHash = block.parentHash;
    }
  }
  return heights;
}

/**
 * `held` with `read` in it, the newer block winning at a height, keeping only the heights `keep`
 * accepts: the window and the blocks still wanted. The rest are read again when asked for.
 */
export function withBlocks(
  held: ReadonlyMap<number, BlockInfo>,
  read: ReadonlyMap<number, BlockInfo>,
  keep: (height: number) => boolean,
): Map<number, BlockInfo> {
  const next = new Map<number, BlockInfo>();
  for (const [height, block] of [...held, ...read]) {
    if (keep(height)) next.set(height, block);
  }
  return next;
}

/** Whether `read` holds a block at a height where `held` holds another: the chain reorganized. */
export function replacesHeld(held: ReadonlyMap<number, BlockInfo>, read: ReadonlyMap<number, BlockInfo>): boolean {
  for (const [height, block] of read) {
    const before = held.get(height);
    if (before !== undefined && before.hash !== block.hash) return true;
  }
  return false;
}

/**
 * The pace and load of the blocks in a window. Genesis carries a fixed timestamp rather than
 * the time it was made, so the pace (`avgIntervalSecs`, `txPerSec`, `txsInSpan`, `longestGap`)
 * covers only the dated blocks, the ones above genesis.
 */
export interface ChainSummary {
  /** How many intervals between consecutive dated blocks the pace covers: their count less one, at least 0. */
  numIntervals: number;
  /** The mean of those intervals, in seconds; `undefined` with none. */
  avgIntervalSecs: number | undefined;
  /** Transactions per second over the dated blocks' span; `undefined` with no interval or a span of 0 s. */
  txPerSec: number | undefined;
  /** Transactions in the `numIntervals` dated blocks above the first, the ones the span covers. */
  txsInSpan: number;
  /** The mean share of `blockGasLimit` the blocks used, 0 to 1; `undefined` without a limit. */
  avgFill: number | undefined;
  /** The block with the most transactions, the highest of equals. */
  busiest: BlockInfo | undefined;
  /** The longest time between a dated block and its dated parent in the window, and the later block. */
  longestGap: { block: BlockInfo; secs: number } | undefined;
}

/** The summary of `window`, lowest block first, against a block gas limit of `blockGasLimit`. */
export function summarize(window: readonly BlockInfo[], blockGasLimit: number | undefined): ChainSummary {
  // Genesis has a fixed timestamp, not the time it was made, so the pace starts at block 1.
  const timed = window.filter((block) => block.height > 0);
  const first = timed[0];
  const last = timed.at(-1);
  const span = first !== undefined && last !== undefined && timed.length >= 2 ? last.timestamp - first.timestamp : 0;
  const txsInSpan = timed.slice(1).reduce((sum, block) => sum + block.txHashes.length, 0);
  let busiest: BlockInfo | undefined;
  let longestGap: ChainSummary["longestGap"];
  window.forEach((block) => {
    if (busiest === undefined || block.txHashes.length >= busiest.txHashes.length) busiest = block;
  });
  timed.forEach((block, index) => {
    const parent = timed[index - 1];
    if (parent !== undefined) {
      const secs = block.timestamp - parent.timestamp;
      if (longestGap === undefined || secs >= longestGap.secs) longestGap = { block, secs };
    }
  });
  return {
    numIntervals: Math.max(timed.length - 1, 0),
    avgIntervalSecs: timed.length >= 2 ? span / (timed.length - 1) : undefined,
    txPerSec: timed.length >= 2 && span > 0 ? txsInSpan / span : undefined,
    txsInSpan,
    avgFill:
      blockGasLimit === undefined || blockGasLimit <= 0 || window.length === 0
        ? undefined
        : window.reduce((sum, block) => sum + block.gas, 0) / window.length / blockGasLimit,
    busiest,
    longestGap,
  };
}

/** One block's figures. */
export interface BlockStats {
  txs: number;
  /** Transfers in its transactions; `undefined` without the bodies. */
  transfers: number | undefined;
  /** Distinct senders; `undefined` without the bodies. */
  senders: number | undefined;
  /**
   * Seconds since its parent; `undefined` when the parent was not read, is not its parent, or is
   * genesis, whose timestamp is fixed.
   */
  intervalSecs: number | undefined;
  /** What its transactions burned: its gas times its base price. */
  burned: bigint;
  /** The sum of its transfers' amounts; `undefined` without the bodies. */
  valueMoved: bigint | undefined;
}

/** The figures of `block`, whose parent is `parent` when it was read. */
export function blockStats(block: BlockInfo, parent: BlockInfo | undefined): BlockStats {
  const transactions = block.transactions;
  return {
    txs: block.txHashes.length,
    transfers: transactions?.reduce((sum, tx) => sum + tx.transfers.length, 0),
    senders: transactions === undefined ? undefined : new Set(transactions.map((tx) => tx.sender)).size,
    // None after genesis, whose timestamp is fixed rather than when it was made.
    intervalSecs:
      parent !== undefined && parent.height > 0 && parent.hash === block.parentHash
        ? block.timestamp - parent.timestamp
        : undefined,
    burned: BigInt(block.gas) * BigInt(block.basePrice),
    valueMoved: transactions?.reduce(
      (sum, tx) => sum + tx.transfers.reduce((txSum, transfer) => txSum + BigInt(transfer.amount), 0n),
      0n,
    ),
  };
}

/** Whether `block` holds a transaction from `address`, one paying it, or one of `hashes`. */
export function touches(block: BlockInfo, address: string, hashes: ReadonlySet<string>): boolean {
  if (block.txHashes.some((hash) => hashes.has(hash))) return true;
  return (
    block.transactions?.some(
      (tx) => tx.sender === address || tx.transfers.some((transfer) => transfer.recipient === address),
    ) ?? false
  );
}

/** How the tip looks: on time, late, or unknown because the node does not answer. */
export type TipHealth = "starting" | "ok" | "late" | "down";

/**
 * The tip's health: `starting` before the first tip read, while nothing has failed; `down` while
 * the node does not answer; `late` once its block is older than `LATE_INTERVALS` block intervals
 * of `targetSecs`.
 */
export function tipHealth(
  tipTimestampSecs: number | undefined,
  nowMs: number,
  targetSecs: number | undefined,
  answering: boolean,
): TipHealth {
  if (!answering) return "down";
  if (tipTimestampSecs === undefined) return "starting";
  if (targetSecs !== undefined && nowMs / 1_000 - tipTimestampSecs > LATE_INTERVALS * targetSecs) return "late";
  return "ok";
}

/** A transfer into an account, found in a block's bodies. */
export interface IncomingTransfer {
  txHash: string;
  sender: string;
  /** In base units, a decimal string. */
  amount: string;
  height: number;
  /** The transaction's position in its block, from 0. */
  position: number;
}

/**
 * The transfers to `address` in `blocks`, oldest first, leaving out the transactions in
 * `excluded` (the ones this browser sent, which Activity shows as its own rows).
 */
export function transfersTo(
  blocks: readonly BlockInfo[],
  address: string,
  excluded: ReadonlySet<string>,
): IncomingTransfer[] {
  const found: IncomingTransfer[] = [];
  for (const block of [...blocks].sort((first, second) => first.height - second.height)) {
    block.transactions?.forEach((tx, position) => {
      if (excluded.has(tx.hash) || tx.sender === address) return;
      for (const transfer of tx.transfers) {
        if (transfer.recipient === address) {
          found.push({ txHash: tx.hash, sender: tx.sender, amount: transfer.amount, height: block.height, position });
        }
      }
    });
  }
  return found;
}

/** How many blocks an account read may be ahead of the polled tip: it is read just after it. */
export const TIP_LAG_BLOCKS = 2;

/** How many of the newest received changes the wallet reads blocks for, to name their senders. */
export const RECEIVED_LOOKUPS = 20;

/**
 * The most blocks one change may hold for the wallet to look for its senders. A change over more
 * blocks (the wallet was not reading the account in between) gets no sender: transfers found in
 * only some of its blocks could name a sender who paid only part of it.
 */
export const BLOCKS_PER_LOOKUP = 5;

/**
 * The heights of the blocks a balance change holds, `heightBefore` excluded and `height`
 * included, newest first; none for a change over more than `BLOCKS_PER_LOOKUP` blocks, or one
 * that replaced a block at its own height.
 */
export function changeHeights(change: { height: number; heightBefore: number }): number[] {
  const span = change.height - change.heightBefore;
  if (span < 1 || span > BLOCKS_PER_LOOKUP) return [];
  return Array.from({ length: span }, (_, offset) => change.height - offset);
}

/**
 * What the lookup of a received change's senders found: its transfers, or why there are none to
 * show:
 * - "reading" until its blocks are read, also for a change up to `TIP_LAG_BLOCKS` above the
 *   polled tip, which an account read saw first;
 * - "too wide" for a change over more than `BLOCKS_PER_LOOKUP` blocks;
 * - "unavailable" when the chain no longer has one of them: more than `TIP_LAG_BLOCKS` above the
 *   tip, or a read found none, as after a devnet restart;
 * - "no bodies" when the node does not hold one's transactions;
 * - "replaced" when the block at the change's height is no longer the one it came with;
 * - "too old" for a change past the newest `RECEIVED_LOOKUPS`.
 */
export type IncomingLookup =
  | IncomingTransfer[]
  | "reading"
  | "too wide"
  | "unavailable"
  | "replaced"
  | "no bodies"
  | "too old";

/**
 * The lookup of `change`'s senders for `address` in `held`, at a tip of height `tipHeight`, with
 * `unavailable` the heights a read found no block at, leaving out the transactions in `excluded`.
 */
export function lookupIncoming(
  change: { height: number; heightBefore: number; blockHash?: string },
  held: ReadonlyMap<number, BlockInfo>,
  tipHeight: number,
  unavailable: ReadonlySet<number>,
  address: string,
  excluded: ReadonlySet<string>,
): IncomingLookup {
  if (change.height - change.heightBefore > BLOCKS_PER_LOOKUP) return "too wide";
  const heights = changeHeights(change);
  // An account read can see a block or two the polled tip has not yet: those are still to read.
  // A height further above the tip is gone, as after a devnet restart to a shorter chain.
  if (heights.some((height) => height > tipHeight + TIP_LAG_BLOCKS || unavailable.has(height))) return "unavailable";
  if (heights.some((height) => height > tipHeight)) return "reading";
  const blocks = heights.map((height) => held.get(height));
  if (blocks.some((block) => block === undefined)) return "reading";
  // The block the change came with, when the wallet kept its hash: another block at its height
  // means a reorganization replaced it, and the blocks there now are not the change's.
  if (change.blockHash !== undefined && blocks[0]?.hash !== change.blockHash) return "replaced";
  // Heights are newest first: each block must be the parent the one above it names. While a
  // reorganization is being repaired, held blocks may come from two branches; read on.
  for (let index = 1; index < blocks.length; index++) {
    if (blocks[index]?.hash !== blocks[index - 1]?.parentHash) return "reading";
  }
  if (blocks.some((block) => block?.transactions === undefined)) return "no bodies";
  return transfersTo(blocks as BlockInfo[], address, excluded);
}
