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

/**
 * How many of the last funded accounts a devnet leaves to people: dev-01's load wallet pays
 * between the first 500 of its 512 (`--wallet-accounts 500`).
 */
export const NUM_PEOPLE_ACCOUNTS = 12;

/** How many accounts a devnet funds when the node does not say: dev-01's. */
export const DEFAULT_FUNDED_ACCOUNTS = 512;

/**
 * The count of funded accounts a deployment sets in `text` (`NEXT_PUBLIC_FUNDED_ACCOUNTS`), or
 * `DEFAULT_FUNDED_ACCOUNTS` when it sets none or something that is not a whole number of at
 * least 2, the fewest a devnet funds.
 */
export function fundedAccountsSetting(text: string | undefined): number {
  const value = text === undefined || text.trim() === "" ? Number.NaN : Number(text);
  return Number.isSafeInteger(value) && value >= 2 ? value : DEFAULT_FUNDED_ACCOUNTS;
}

/** The faucet's funded index when the deployment names one (`NEXT_PUBLIC_FAUCET_INDEX`). */
const FAUCET_INDEX_SETTING =
  process.env.NEXT_PUBLIC_FAUCET_INDEX === undefined || process.env.NEXT_PUBLIC_FAUCET_INDEX.trim() === ""
    ? undefined
    : Number(process.env.NEXT_PUBLIC_FAUCET_INDEX);

/** The funded accounts a devnet leaves to people, and the faucet among them. */
export interface PeopleAccounts {
  /** The first of them. */
  first: number;
  /** The last of them, inclusive. */
  last: number;
  /** The faucet's funded index, one of `first` to `last`. */
  faucet: number;
  /** The ones a person may act as: all of them but the faucet, lowest first. */
  pickable: number[];
}

/**
 * The last `NUM_PEOPLE_ACCOUNTS` of the `numFundedAccounts` a devnet funds (500 to 511 of 512),
 * which its load wallet stays off. The faucet is `faucetIndex` when that is one of them, and the
 * last of them otherwise: an account the load wallet pays from would race it for nonces.
 */
export function peopleAccounts(
  numFundedAccounts: number,
  faucetIndex: number | undefined = FAUCET_INDEX_SETTING,
): PeopleAccounts {
  const last = Math.max(numFundedAccounts - 1, 0);
  const first = Math.max(numFundedAccounts - NUM_PEOPLE_ACCOUNTS, 0);
  const faucet =
    faucetIndex !== undefined && Number.isSafeInteger(faucetIndex) && faucetIndex >= first && faucetIndex <= last
      ? faucetIndex
      : last;
  const pickable = Array.from({ length: last - first + 1 }, (_, offset) => first + offset).filter(
    (index) => index !== faucet,
  );
  return { first, last, faucet, pickable };
}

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
