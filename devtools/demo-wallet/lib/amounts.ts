/**
 * Amounts in base units, as the node API writes them: decimal strings of a u128. The wallet
 * computes with BigInt and never with JavaScript numbers, which are exact only up to 2^53.
 */

/** The largest amount the ledger holds, 2^128 - 1. */
export const MAX_AMOUNT = (1n << 128n) - 1n;

/** `amount` (a decimal string) with its digits grouped by threes, for example 1,250,000. */
export function formatAmount(amount: string | bigint): string {
  const digits = typeof amount === "bigint" ? amount.toString() : amount;
  return digits.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

/** A signed change of balance, with its sign: +250,000 or −250,000 (a minus sign, not a hyphen). */
export function formatDelta(delta: bigint): string {
  if (delta === 0n) {
    return "0";
  }
  return delta > 0n ? `+${formatAmount(delta)}` : `−${formatAmount(-delta)}`;
}

/** Why a person's input is not an amount to send. */
export type AmountInputError = "empty" | "not-a-number" | "zero" | "too-large";

/**
 * The amount a person typed, as a canonical decimal string: digits, with commas, spaces and
 * underscores between them allowed and dropped. Leading zeros are dropped too.
 */
export function parseAmountInput(text: string): { amount: string } | { error: AmountInputError } {
  const compact = text.trim().replace(/[,_\s]/g, "");
  if (compact === "") {
    return { error: "empty" };
  }
  if (!/^\d+$/.test(compact)) {
    return { error: "not-a-number" };
  }
  const value = BigInt(compact);
  if (value === 0n) {
    return { error: "zero" };
  }
  if (value > MAX_AMOUNT) {
    return { error: "too-large" };
  }
  return { amount: value.toString() };
}

/** The words the wallet shows for an amount input error. */
export function describeAmountInputError(error: AmountInputError): string {
  switch (error) {
    case "empty":
      return "Enter an amount.";
    case "not-a-number":
      return "Use digits only, in base units.";
    case "zero":
      return "Send more than 0.";
    case "too-large":
      return "That is more than the ledger holds.";
  }
}
