/**
 * The devnet's faucet: one account the genesis funds, whose key every wallet derives, since a
 * devnet's funded keys come from public seeds. Mint is a transfer from the faucet to your own
 * account; no node change is needed for it.
 *
 * The faucet sends one transaction at a time, like any account: the pool holds one per account
 * and the next nonce waits for a block. Two people minting in one block collide, so Mint tries
 * again at the next block when the node's answer says the faucet is busy.
 */

import type { SubmitOutcome } from "./nodeApi";
import { PEOPLE_LAST_INDEX } from "./recipient";

/** The faucet's funded index: the last of the people's range unless the deployment says otherwise. */
export const FAUCET_INDEX = Number(process.env.NEXT_PUBLIC_FAUCET_INDEX ?? PEOPLE_LAST_INDEX);

/** What Mint sends when the person changes nothing: enough for thousands of transfers' fees. */
export const DEFAULT_MINT_AMOUNT = "1000000000";
/** The most one Mint sends, so one click cannot empty the faucet. */
export const MAX_MINT_AMOUNT = 1_000_000_000_000n;
/** How many blocks Mint tries before it gives up on a busy faucet. */
export const MAX_MINT_ATTEMPTS = 5;

/**
 * The refusals that mean the faucet is busy rather than that the mint is wrong: its nonce moved
 * under the mint (NONCE_EXPIRED, NONCE_AHEAD), or the pool holds one of its transactions and the
 * mint does not outbid it (MARGIN_NOT_MET).
 */
const BUSY_CODES = new Set(["NONCE_EXPIRED", "NONCE_AHEAD", "MARGIN_NOT_MET"]);

/**
 * Whether `outcome` refuses a mint only because the faucet is busy: its nonce moved under the
 * mint, or the pool already holds one of its transactions. Such a mint is worth sending again at
 * the next block.
 */
export function isFaucetBusy(outcome: SubmitOutcome): boolean {
  if (outcome.kind !== "refused") {
    return false;
  }
  if (outcome.code !== undefined) {
    return BUSY_CODES.has(outcome.code);
  }
  return /nonce|pool|replace/i.test(outcome.reason);
}
