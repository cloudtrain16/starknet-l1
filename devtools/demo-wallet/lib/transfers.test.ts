import { describe, expect, it } from "vitest";

import { MAX_TRANSFERS, parseTransferLines, repeatedRecipients, totalOf } from "./transfers";

const address = "0x" + "ab".repeat(32);

describe("parseTransferLines", () => {
  it("reads a recipient and an amount per line, with a comma, a tab or spaces", () => {
    expect(parseTransferLines(`500, 1,000\n\n${address}\t250000\n  #501   7  \r\n`)).toEqual({
      rows: [
        { to: "500", amount: "1,000" },
        { to: address, amount: "250000" },
        { to: "#501", amount: "7" },
      ],
    });
  });

  it("takes an amount grouped as the amount field allows, so the form's own rows paste back", () => {
    const rows = [
      { to: "500", amount: "1 000_000" },
      { to: address, amount: "1,000" },
      { to: "#501", amount: "7" },
    ];
    expect(parseTransferLines(rows.map((row) => `${row.to}, ${row.amount}`).join("\n"))).toEqual({ rows });
  });

  it("refuses a line whose amount holds a second separator, rather than guessing", () => {
    expect(parseTransferLines("1,000, 250")).toEqual({
      error: 'Line 1 is not a recipient and an amount: "1,000, 250".',
    });
    expect(parseTransferLines(`${address}, 1,000, 500`)).toEqual({
      error: `Line 1 is not a recipient and an amount: "${address}, 1,000, 500".`,
    });
    // An amount may start with one grouping mark, as the amount field allows.
    expect(parseTransferLines("500, ,500")).toEqual({ rows: [{ to: "500", amount: ",500" }] });
  });

  it("names a line without both parts", () => {
    expect(parseTransferLines("500, 10\n501")).toEqual({ error: 'Line 2 is not a recipient and an amount: "501".' });
    expect(parseTransferLines("500, ten")).toEqual({ error: 'Line 1 is not a recipient and an amount: "500, ten".' });
  });

  it("refuses an empty list and more transfers than a transaction holds", () => {
    expect(parseTransferLines(" \n ")).toEqual({ error: "Paste one recipient and amount per line, such as 500, 1000." });
    const lines = Array.from({ length: MAX_TRANSFERS + 1 }, (_, index) => `${500 + (index % 11)}, 1`).join("\n");
    expect(parseTransferLines(lines)).toEqual({ error: "17 transfers: a transaction holds at most 16." });
    expect("rows" in parseTransferLines(lines.split("\n").slice(0, MAX_TRANSFERS).join("\n"))).toBe(true);
  });
});

describe("totalOf", () => {
  it("adds amounts past the range of a number", () => {
    expect(totalOf(["340282366920938463463374607431768211455", "1"])).toBe(2n ** 128n);
    expect(totalOf([])).toBe(0n);
  });
});

describe("repeatedRecipients", () => {
  it("names each recipient that appears more than once, once", () => {
    expect(repeatedRecipients(["0xa", "0xb", "0xa", "0xc", "0xa", "0xb"])).toEqual(["0xa", "0xb"]);
    // First appearance, not the order of the second: b repeats before a does.
    expect(repeatedRecipients(["0xa", "0xb", "0xb", "0xa"])).toEqual(["0xa", "0xb"]);
    expect(repeatedRecipients(["0xa", "0xb"])).toEqual([]);
  });
});
