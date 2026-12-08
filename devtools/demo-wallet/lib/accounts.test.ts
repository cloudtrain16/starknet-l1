import { describe, expect, it } from "vitest";

import { type OwnAccount, keyName, mergeOwnAccounts, nextOwnLabel, randomSeedHex } from "./accounts";

describe("randomSeedHex", () => {
  it("writes the generator's bytes as 0x hex of the asked length", () => {
    const counting = (bytes: Uint8Array) => bytes.map((_, index) => index * 17);
    expect(randomSeedHex(4, counting)).toBe("0x00112233");
    expect(randomSeedHex(48)).toMatch(/^0x[0-9a-f]{96}$/);
  });

  it("draws different seeds each time", () => {
    expect(randomSeedHex(48)).not.toBe(randomSeedHex(48));
  });
});

describe("nextOwnLabel", () => {
  const account = (label: string): OwnAccount => ({ label, scheme: "SLH-DSA-SHA2-128s", seed: "0x00", address: "0x00", createdAt: 0 });

  it("numbers accounts from 1 and skips labels in use", () => {
    expect(nextOwnLabel([])).toBe("My account 1");
    expect(nextOwnLabel([account("My account 1")])).toBe("My account 2");
    expect(nextOwnLabel([account("My account 2")])).toBe("My account 3");
  });
});

describe("keyName", () => {
  it("names funded and seed keys apart", () => {
    expect(keyName({ kind: "funded", network: 1, scheme: "SLH-BLAKE2s-128s", index: 511 })).toBe(
      "funded/1/SLH-BLAKE2s-128s/511",
    );
    expect(keyName({ kind: "seed", scheme: "SLH-DSA-SHA2-128s", seed: "0xab" })).toBe("seed/SLH-DSA-SHA2-128s/0xab");
  });
});

describe("mergeOwnAccounts", () => {
  const account = (address: string, createdAt: number): OwnAccount => ({
    label: `My account ${createdAt}`,
    scheme: "SLH-BLAKE2s-128s",
    seed: `0x${address.slice(2).repeat(48).slice(0, 96)}`,
    address,
    createdAt,
  });

  it("keeps an account another tab made after this one loaded", () => {
    const first = account("0x01", 1);
    const madeInOtherTab = account("0x02", 2);
    const madeHere = account("0x03", 3);
    expect(mergeOwnAccounts([first, madeInOtherTab], [first, madeHere])).toEqual([first, madeInOtherTab, madeHere]);
  });

  it("gives the same list whichever side holds what, so two tabs agree", () => {
    const first = account("0x01", 5);
    const second = account("0x02", 5);
    expect(mergeOwnAccounts([second], [first])).toEqual([first, second]);
    expect(mergeOwnAccounts([first], [second])).toEqual([first, second]);
    expect(mergeOwnAccounts([], [])).toEqual([]);
  });
});
