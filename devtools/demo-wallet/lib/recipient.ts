/** Who a person means by what they typed in the To field: a funded index, or an address. */

/**
 * The lowest and highest funded index kept for people: dev-01's own load wallet stays off
 * accounts 500 to 511 (a flag of the node API work). The faucet is one of them.
 */
export const PEOPLE_FIRST_INDEX = 500;
export const PEOPLE_LAST_INDEX = 511;

export type RecipientInput =
  | { kind: "index"; index: number }
  | { kind: "address"; address: string }
  | { kind: "invalid"; reason: string };

/**
 * `text` read as a funded index (`451` or `#451`) or an address (`0x` and 64 hex digits). An
 * index may be any funded account of the devnet, not only the people's range.
 */
export function parseRecipient(text: string, numFundedAccounts: number): RecipientInput {
  const trimmed = text.trim();
  if (trimmed === "") {
    return { kind: "invalid", reason: "Enter a funded index such as 500, or an address." };
  }
  const indexMatch = /^#?(\d{1,7})$/.exec(trimmed);
  if (indexMatch !== null) {
    const index = Number(indexMatch[1]);
    if (index >= numFundedAccounts) {
      return { kind: "invalid", reason: `The devnet funds accounts 0 to ${numFundedAccounts - 1}.` };
    }
    return { kind: "index", index };
  }
  if (/^0x[0-9a-fA-F]{64}$/.test(trimmed)) {
    return { kind: "address", address: trimmed.toLowerCase() };
  }
  if (trimmed.startsWith("0x")) {
    return { kind: "invalid", reason: "An address is 0x and 64 hex digits." };
  }
  return { kind: "invalid", reason: "Enter a funded index such as 500, or an address." };
}

/** `address` shortened for display: 0x and the first and last four digits. */
export function shortAddress(address: string): string {
  return address.length <= 14 ? address : `${address.slice(0, 6)}…${address.slice(-4)}`;
}
