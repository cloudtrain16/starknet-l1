/**
 * An account's activity, as the wallet lists it: its transfers out, its mints, what it received,
 * and what left it from somewhere else, newest first. Built from the log of what this browser sent
 * and the balance changes it saw.
 */

import type { BalanceChange } from "./balanceHistory";
import type { SentTransaction } from "./sentLog";

/** One line of an account's activity. `at` orders them, in milliseconds since the Unix epoch. */
export type ActivityItem =
  | { kind: "sent"; at: number; entry: SentTransaction }
  | { kind: "minted"; at: number; entry: SentTransaction }
  | {
      kind: "received";
      at: number;
      change: BalanceChange;
      /** What the change paid in from others, in base units, a decimal string. */
      amount: string;
      /** Whether the change also holds this browser's transfer: `amount` is then net of its fee. */
      besideMyTransfer: boolean;
    }
  | { kind: "elsewhere"; at: number; change: BalanceChange }
  /** A change from a block that replaced the tip block at the same height: shown as it is. */
  | { kind: "replaced"; at: number; change: BalanceChange };

/**
 * The activity of the account at `address`, newest first.
 *
 * - A mint shows once, as a mint, and not again as an amount received in its block.
 * - A change that moved the account's nonce is its own transfer when this browser sent one at
 *   that nonce that the node neither refused nor lost track of. Otherwise it was sent from
 *   somewhere else: the wallet points it out, since two people on one account race each other's
 *   nonces.
 * - What else a change paid in shows as received. Beside this browser's transfers, the change is
 *   their amounts out, their fees out, and the rest in, so what shows is the rest net of the fees,
 *   when it is above zero: the API reports no fee per transaction to take it apart further.
 * - A change that moved the nonce back, as undoing a block does, is none of these.
 * - A change from a block that replaced the tip block at the same height shows as such, with no
 *   reading of what it holds: balances alone cannot tell what the old block and the new one each
 *   held, so the wallet does not guess.
 */
export function activityOf(address: string, sent: SentTransaction[], changes: BalanceChange[]): ActivityItem[] {
  const mine = sent.filter((entry) => entry.kind === "transfer" && entry.from === address);
  const mints = sent.filter((entry) => entry.kind === "mint" && paysTo(entry, address));
  // A transfer the node refused, or no longer knows (dropped from the pool, or a devnet that
  // started over), used no nonce: someone else's transaction at that nonce is not ours. Of two
  // sends at one nonce, the newer is the one that can have used it.
  const myTransfers = new Map<number, SentTransaction>();
  for (const entry of mine) {
    if (entry.answer.kind === "refused" || entry.status?.kind === "unknown") continue;
    const held = myTransfers.get(entry.nonce);
    if (held === undefined || entry.sentAt > held.sentAt) myTransfers.set(entry.nonce, entry);
  }
  // An included mint is in the change that first showed its block, which need not end at it:
  // reads can skip blocks. That is the oldest change seen after the mint was sent whose blocks
  // hold the mint's block: after the chain went back (a devnet that started over), a later change
  // can hold the same height without holding the mint. When no kept change qualifies (dropped
  // from the bounded list, or before the wallet tracked the account), it is taken out of none.
  const oldestFirst = [...changes].sort((first, second) => first.seenAt - second.seenAt);
  const mintedIn = new Map<BalanceChange, bigint>();
  for (const entry of mints) {
    if (entry.status?.kind !== "included") continue;
    const height = entry.status.height;
    const change = oldestFirst.find(
      (candidate) => candidate.seenAt >= entry.sentAt && holdsBlock(candidate, height),
    );
    if (change !== undefined) {
      mintedIn.set(change, (mintedIn.get(change) ?? 0n) + BigInt(entry.amount));
    }
  }
  const items: ActivityItem[] = [
    ...mine.map((entry): ActivityItem => ({ kind: "sent", at: entry.sentAt, entry })),
    ...mints.map((entry): ActivityItem => ({ kind: "minted", at: entry.sentAt, entry })),
  ];
  for (const change of changes) {
    if (change.heightBefore === change.height) {
      items.push({ kind: "replaced", at: change.seenAt, change });
      continue;
    }
    const othersIn = BigInt(change.delta) - (mintedIn.get(change) ?? 0n);
    if (change.nonceAfter > change.nonceBefore) {
      // A change moves the nonce once per transaction it holds, several when reads skipped
      // blocks. It is this browser's only when every one of them is: otherwise the whole change
      // shows as sent from somewhere else, since its parts cannot be told apart.
      const transfers = myTransfersFrom(myTransfers, change.nonceBefore, change.nonceAfter);
      if (transfers === undefined) {
        items.push({ kind: "elsewhere", at: change.seenAt, change });
        continue;
      }
      const netIn = othersIn + transfers.reduce((total, transfer) => total + BigInt(transfer.amount), 0n);
      if (netIn > 0n) {
        items.push({ kind: "received", at: change.seenAt, change, amount: netIn.toString(), besideMyTransfer: true });
      }
    } else if (change.nonceAfter === change.nonceBefore && othersIn > 0n) {
      items.push({ kind: "received", at: change.seenAt, change, amount: othersIn.toString(), besideMyTransfer: false });
    }
  }
  return items.sort((first, second) => second.at - first.at);
}

/**
 * This browser's transfers at every nonce from `nonceBefore` up to `nonceAfter` (exclusive), or
 * `undefined` when one of those nonces has none.
 */
function myTransfersFrom(
  myTransfers: Map<number, SentTransaction>,
  nonceBefore: number,
  nonceAfter: number,
): SentTransaction[] | undefined {
  // More nonces than the log holds entries cannot all be this browser's.
  if (nonceAfter - nonceBefore > myTransfers.size) {
    return undefined;
  }
  const transfers: SentTransaction[] = [];
  for (let nonce = nonceBefore; nonce < nonceAfter; nonce++) {
    const transfer = myTransfers.get(nonce);
    if (transfer === undefined) {
      return undefined;
    }
    transfers.push(transfer);
  }
  return transfers;
}

/**
 * Whether `change` holds block `height`: the blocks after the read before it, up to its own
 * height. A change from a replaced tip block holds none, since what it holds is not known.
 */
function holdsBlock(change: BalanceChange, height: number): boolean {
  return change.heightBefore < height && height <= change.height;
}

/**
 * The hashes of the transactions Activity shows as rows of their own for the account at
 * `address`: the transfers it sent and its mints. A transfer into it from another account this
 * browser holds is not one of them: for this account it is received.
 */
export function ownRowHashes(sent: SentTransaction[], address: string): Set<string> {
  return new Set(
    sent
      .filter((entry) => (entry.kind === "mint" ? paysTo(entry, address) : entry.from === address))
      .map((entry) => entry.hash),
  );
}

/** Whether one of `sent`'s transfers pays `address`. */
function paysTo(sent: SentTransaction, address: string): boolean {
  return sent.transfers.some((transfer) => transfer.to === address);
}
