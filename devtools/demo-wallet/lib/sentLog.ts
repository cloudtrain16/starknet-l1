/**
 * The transactions this browser sent, kept across reloads. A refusal lives only here: the node
 * keeps no record of what it refused.
 */

import type { SubmitOutcome, TxStatus } from "./nodeApi";

/** One transaction this browser sent. */
export interface SentTransaction {
  /** A transfer from the person's account, or a mint: a transfer from the faucet to them. */
  kind: "transfer" | "mint";
  /** The transaction's hash, 0x hex. */
  hash: string;
  /** The name of the account that sent it, as the wallet shows it. */
  fromLabel: string;
  from: string;
  /** The sender's nonce the transaction used. */
  nonce: number;
  to: string;
  /** The amount sent, a decimal string. */
  amount: string;
  /** The gas the wallet computed for it. */
  gas: number;
  /** The most it could pay, a decimal string. */
  maxFee: string;
  /** When it was submitted, in milliseconds since the Unix epoch. */
  sentAt: number;
  /** How long the signature took, in milliseconds. */
  signingMs: number;
  /** The node's answer to the submission. */
  answer: SubmitOutcome;
  /** The latest status read; `undefined` until the first read. */
  status: TxStatus | undefined;
}

/** How many sent transactions the wallet keeps. */
export const MAX_SENT_KEPT = 100;

/**
 * Whether the wallet still asks the node about `sent`: accepted (or sent with its answer lost),
 * and neither in a block nor unknown to the node. A transaction the node no longer knows, after
 * its pool dropped it or a devnet started over, is closed: it no longer holds the account's next
 * transaction back.
 */
export function isOpen(sent: SentTransaction): boolean {
  if (sent.answer.kind === "refused") {
    return false;
  }
  const status = sent.status?.kind;
  return status !== "included" && status !== "unknown";
}

/** `log` with `sent` first, keeping at most [`MAX_SENT_KEPT`]. */
export function withSent(log: SentTransaction[], sent: SentTransaction): SentTransaction[] {
  return [sent, ...log].slice(0, MAX_SENT_KEPT);
}

/**
 * The entries of `stored` and of `held`, each once, newest first, keeping at most
 * [`MAX_SENT_KEPT`]. Where both hold one, `held`'s wins: the tab's own poll keeps its statuses.
 * A tab writes its log through this, so one that loaded before another tab sent never erases
 * what that tab sent.
 */
export function mergeSentLogs(stored: SentTransaction[], held: SentTransaction[]): SentTransaction[] {
  const byKey = new Map<string, SentTransaction>();
  for (const sent of [...stored, ...held]) {
    byKey.set(`${sent.hash}:${sent.sentAt}`, sent);
  }
  return [...byKey.values()]
    .sort((first, second) => second.sentAt - first.sentAt || first.hash.localeCompare(second.hash))
    .slice(0, MAX_SENT_KEPT);
}

/** `log` with the statuses in `statuses` applied by hash. */
export function withStatuses(
  log: SentTransaction[],
  statuses: Map<string, TxStatus>,
): SentTransaction[] {
  return log.map((sent) => {
    const status = statuses.get(sent.hash);
    return status === undefined ? sent : { ...sent, status };
  });
}

/** The words the wallet shows for where `sent` is. */
export function describeSent(sent: SentTransaction): string {
  if (sent.answer.kind === "refused") {
    return `Refused: ${sent.answer.reason}`;
  }
  const status = sent.status;
  if (status === undefined) {
    if (sent.answer.kind === "unconfirmed") {
      return `Sent, but the node's answer was lost (${sent.answer.reason}). Asking for its status`;
    }
    // Until the first status read, where the node said it put the transaction.
    switch (sent.answer.where) {
      case "pool":
        return "In the pool, waiting for a block";
      case "waiting":
        return "Held by the node, not in the pool";
      case "included":
        return "In a block";
    }
  }
  if (status.kind === "pool") {
    return status.priceBelowBase
      ? "In the pool; its price is below the next base price, so it waits for the base price to fall"
      : "In the pool, waiting for a block";
  }
  switch (status.kind) {
    case "waiting":
      return "Held by the node, not in the pool";
    case "unknown":
      return "Not known to the node";
    case "included":
      return status.depth <= 1
        ? `In block ${status.height.toLocaleString("en-US")}`
        : `In block ${status.height.toLocaleString("en-US")}, ${status.depth} deep`;
  }
}
