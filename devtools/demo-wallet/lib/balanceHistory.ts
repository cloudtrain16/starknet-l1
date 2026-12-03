/**
 * Balance tracking: each watched account's balance and nonce as read at successive tips, and
 * the changes between reads, each with the height of the tip that showed it.
 */

/** An account as read at one tip. */
export interface BalanceSnapshot {
  /** The balance in base units, a decimal string. */
  balance: string;
  nonce: number;
  /** The height of the tip the read saw. */
  height: number;
  /** The hash of that tip; `undefined` when the node did not name it. */
  hash?: string;
}

/** A change between two reads of one account. */
export interface BalanceChange {
  /** The height of the tip that first showed the new balance. */
  height: number;
  /**
   * That tip's hash, which names the block at `height` the change came with; `undefined` for a
   * change recorded before the wallet kept it, or when the node did not name its tip.
   */
  blockHash?: string;
  /**
   * The height of the read before it: the change holds the blocks after `heightBefore` up to
   * `height` (inclusive), more than one when reads skipped blocks. Equal to `height` when a
   * block replaced the tip block at the same height; such a change holds no block the wallet can
   * name, and Activity shows it as a replaced block.
   */
  heightBefore: number;
  /** The new balance minus the old, a signed decimal string. */
  delta: string;
  /** The balance after the change. */
  balance: string;
  nonceBefore: number;
  nonceAfter: number;
  /** When the wallet saw it, in milliseconds since the Unix epoch. */
  seenAt: number;
}

/** How many changes the wallet keeps per account. */
export const MAX_CHANGES_KEPT = 50;

/**
 * The change from `previous` to `current`, seen at `seenAt`; `undefined` when nothing changed
 * or when there is no earlier read to compare with.
 */
export function balanceChange(
  previous: BalanceSnapshot | undefined,
  current: BalanceSnapshot,
  seenAt: number,
): BalanceChange | undefined {
  if (previous === undefined) {
    return undefined;
  }
  if (previous.balance === current.balance && previous.nonce === current.nonce) {
    return undefined;
  }
  return {
    height: current.height,
    ...(current.hash === undefined ? {} : { blockHash: current.hash }),
    heightBefore: previous.height,
    delta: (BigInt(current.balance) - BigInt(previous.balance)).toString(),
    balance: current.balance,
    nonceBefore: previous.nonce,
    nonceAfter: current.nonce,
    seenAt,
  };
}

/** What the wallet tracks of one account: its last read and the changes it saw. */
export interface TrackedBalance {
  last: BalanceSnapshot | undefined;
  changes: BalanceChange[];
}

/**
 * `tracked` after a read `current` seen at `seenAt`. The wallet's reads never overlap, so the
 * latest read is the account as it is. A read at a lower tip than the last one means the chain
 * went back, by a reorganization or a devnet that started over: the wallet takes the account as
 * it now is and records no change, since no block made one.
 */
export function withSnapshot(
  tracked: TrackedBalance | undefined,
  current: BalanceSnapshot,
  seenAt: number,
): TrackedBalance {
  const last = tracked?.last;
  const changes = tracked?.changes ?? [];
  if (last !== undefined && current.height < last.height) {
    return { last: current, changes };
  }
  const change = balanceChange(last, current, seenAt);
  return { last: current, changes: change === undefined ? changes : withChange(changes, change) };
}

/** `changes` with `change` first, keeping at most [`MAX_CHANGES_KEPT`]. */
export function withChange(changes: BalanceChange[], change: BalanceChange): BalanceChange[] {
  return [change, ...changes].slice(0, MAX_CHANGES_KEPT);
}
