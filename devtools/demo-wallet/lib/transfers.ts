/**
 * The transfers of one transaction as the Send form holds them: up to `MAX_TRANSFERS` rows of a
 * recipient and an amount, typed or pasted as a list.
 */

/** The most transfers one transaction holds (`ledger_core`'s transfer body; the signer refuses more). */
export const MAX_TRANSFERS = 16;

/** One row of the Send form, as typed. */
export interface TransferDraft {
  /** A funded index or an address. */
  to: string;
  /**
   * An amount in base units as typed: digits, which may be grouped by commas, underscores or
   * spaces; `parseAmountInput` reads it.
   */
  amount: string;
}

/**
 * The rows of a pasted list, one transfer per line: a recipient, then an amount, separated by a
 * comma, a tab or spaces. Blank lines are skipped. A line without both parts, or more than
 * `MAX_TRANSFERS` lines, is an error that names it.
 */
export function parseTransferLines(text: string): { rows: TransferDraft[] } | { error: string } {
  const rows: TransferDraft[] = [];
  const lines = text.split(/\r?\n/);
  for (const [index, line] of lines.entries()) {
    const trimmed = line.trim();
    if (trimmed === "") continue;
    // The recipient (an index or an address) holds no comma or space, so it ends at the first
    // one. The amount is digit groups joined by one comma, underscore or space each ("1,000",
    // "1 000", "1_000"), as the amount field takes them, and may start with one of those. A second
    // separator, as in "1,000, 250", is not an amount: the line is refused, not guessed at.
    const match = /^([^\s,]+)\s*[,\t ]\s*([,_]?\d+(?:[,_ ]\d+)*)$/.exec(trimmed);
    if (match === null || match[1] === undefined || match[2] === undefined) {
      return { error: `Line ${index + 1} is not a recipient and an amount: "${trimmed}".` };
    }
    rows.push({ to: match[1], amount: match[2] });
  }
  if (rows.length === 0) {
    return { error: "Paste one recipient and amount per line, such as 500, 1000." };
  }
  if (rows.length > MAX_TRANSFERS) {
    return { error: `${rows.length} transfers: a transaction holds at most ${MAX_TRANSFERS}.` };
  }
  return { rows };
}

/** The sum of `amounts`, decimal strings of base units. */
export function totalOf(amounts: readonly string[]): bigint {
  return amounts.reduce((sum, amount) => sum + BigInt(amount), 0n);
}

/** The recipients that appear more than once in `recipients`, each once, in first-seen order. */
export function repeatedRecipients(recipients: readonly string[]): string[] {
  const counts = new Map<string, number>();
  for (const recipient of recipients) {
    counts.set(recipient, (counts.get(recipient) ?? 0) + 1);
  }
  // A Map keeps the order keys were first set: the order the recipients first appear.
  return [...counts].filter(([, count]) => count > 1).map(([recipient]) => recipient);
}
