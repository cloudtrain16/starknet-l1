import { describe, expect, it } from "vitest";

import { MAX_AMOUNT, formatAmount, formatDelta, parseAmountInput } from "./amounts";

describe("formatAmount", () => {
  it("groups digits by threes", () => {
    expect(formatAmount("0")).toBe("0");
    expect(formatAmount("999")).toBe("999");
    expect(formatAmount("1000")).toBe("1,000");
    expect(formatAmount("1000000000000000")).toBe("1,000,000,000,000,000");
    expect(formatAmount(1250000n)).toBe("1,250,000");
  });
});

describe("formatDelta", () => {
  it("writes the sign, with a true minus", () => {
    expect(formatDelta(250000n)).toBe("+250,000");
    expect(formatDelta(-1106096n)).toBe("−1,106,096");
    expect(formatDelta(0n)).toBe("0");
  });
});

describe("parseAmountInput", () => {
  it("reads digits with separators and drops leading zeros", () => {
    expect(parseAmountInput("250000")).toEqual({ amount: "250000" });
    expect(parseAmountInput(" 1,250,000 ")).toEqual({ amount: "1250000" });
    expect(parseAmountInput("1_000")).toEqual({ amount: "1000" });
    expect(parseAmountInput("007")).toEqual({ amount: "7" });
    expect(parseAmountInput(MAX_AMOUNT.toString())).toEqual({ amount: MAX_AMOUNT.toString() });
  });

  it("refuses what is not an amount to send", () => {
    expect(parseAmountInput("")).toEqual({ error: "empty" });
    expect(parseAmountInput("   ")).toEqual({ error: "empty" });
    expect(parseAmountInput("1.5")).toEqual({ error: "not-a-number" });
    expect(parseAmountInput("-5")).toEqual({ error: "not-a-number" });
    expect(parseAmountInput("1e6")).toEqual({ error: "not-a-number" });
    expect(parseAmountInput("0")).toEqual({ error: "zero" });
    expect(parseAmountInput("0,000")).toEqual({ error: "zero" });
    expect(parseAmountInput((MAX_AMOUNT + 1n).toString())).toEqual({ error: "too-large" });
  });
});
