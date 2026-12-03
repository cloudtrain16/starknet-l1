import { describe, expect, it } from "vitest";

import { parseRecipient, shortAddress } from "./recipient";

const address = "0x" + "Ab".repeat(32);

describe("parseRecipient", () => {
  it("reads a funded index, with or without #", () => {
    expect(parseRecipient("451", 512)).toEqual({ kind: "index", index: 451 });
    expect(parseRecipient(" #0 ", 512)).toEqual({ kind: "index", index: 0 });
  });

  it("refuses an index the devnet does not fund", () => {
    expect(parseRecipient("512", 512)).toEqual({ kind: "invalid", reason: "The devnet funds accounts 0 to 511." });
  });

  it("reads an address in either case and lowers it", () => {
    expect(parseRecipient(address, 512)).toEqual({ kind: "address", address: address.toLowerCase() });
  });

  it("refuses what is neither", () => {
    expect(parseRecipient("", 512).kind).toBe("invalid");
    expect(parseRecipient("0x1234", 512)).toEqual({ kind: "invalid", reason: "An address is 0x and 64 hex digits." });
    expect(parseRecipient("bob", 512).kind).toBe("invalid");
    expect(parseRecipient("-3", 512).kind).toBe("invalid");
  });
});

describe("shortAddress", () => {
  it("keeps the prefix, four digits and the last four", () => {
    expect(shortAddress("0x9e9e145e840ca3d8bbade52673dad2a9d3c94d7fa82aa5f914acdc8fe35f29dc")).toBe("0x9e9e…29dc");
  });
});
