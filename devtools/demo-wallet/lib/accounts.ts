/** The accounts a wallet acts for, and the keys behind them. */

/** Which key signs: a devnet's funded account, or a seed this browser drew. */
export type KeyRef =
  | { kind: "funded"; network: number; scheme: string; index: number }
  | { kind: "seed"; scheme: string; seed: string };

/** An account made in this browser. Its seed stays in this browser's storage: devnet only. */
export interface OwnAccount {
  label: string;
  scheme: string;
  /** The key's seed, 0x hex of the scheme's seed length. */
  seed: string;
  address: string;
  /** When it was made, in milliseconds since the Unix epoch. */
  createdAt: number;
}

/**
 * The accounts in `stored` and in `held`, each once, oldest first. A tab writes its accounts
 * through this, so one that loaded before another tab made an account never erases it: an
 * account's seed may have no other copy.
 */
export function mergeOwnAccounts(stored: OwnAccount[], held: OwnAccount[]): OwnAccount[] {
  const byAddress = new Map<string, OwnAccount>();
  for (const account of [...stored, ...held]) {
    byAddress.set(account.address, account);
  }
  return [...byAddress.values()].sort(
    (first, second) => first.createdAt - second.createdAt || first.address.localeCompare(second.address),
  );
}

/** Which account the wallet acts as. */
export type AccountChoice = { kind: "own"; address: string } | { kind: "funded"; index: number };

/** The account the wallet acts as, with what signs for it. */
export interface ActiveAccount {
  label: string;
  /** One to three characters for the avatar. */
  badge: string;
  address: string;
  key: KeyRef;
}

/** The map key of a key in the signer worker. */
export function keyName(ref: KeyRef): string {
  return ref.kind === "funded"
    ? `funded/${ref.network}/${ref.scheme}/${ref.index}`
    : `seed/${ref.scheme}/${ref.seed}`;
}

/**
 * `numBytes` random bytes as 0x hex, from the browser's cryptographic generator. `fill` is the
 * generator; tests pass their own.
 */
export function randomSeedHex(
  numBytes: number,
  fill: (bytes: Uint8Array) => Uint8Array = (bytes) => crypto.getRandomValues(bytes),
): string {
  const bytes = fill(new Uint8Array(numBytes));
  return `0x${Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

/** The label of the next account made in this browser: My account 1, then 2, and so on. */
export function nextOwnLabel(accounts: OwnAccount[]): string {
  const taken = new Set(accounts.map((account) => account.label));
  let number = accounts.length + 1;
  while (taken.has(`My account ${number}`)) {
    number++;
  }
  return `My account ${number}`;
}
