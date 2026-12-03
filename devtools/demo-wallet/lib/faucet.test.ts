import { describe, expect, it } from "vitest";

import { isFaucetBusy } from "./faucet";

describe("isFaucetBusy", () => {
  it("is false for an accepted mint", () => {
    expect(isFaucetBusy({ kind: "accepted", hash: "0x01", where: "pool" })).toBe(false);
  });

  it("reads the refusal code when the node gives one", () => {
    expect(isFaucetBusy({ kind: "refused", reason: "anything", code: "NONCE_EXPIRED" })).toBe(true);
    expect(isFaucetBusy({ kind: "refused", reason: "anything", code: "NONCE_AHEAD" })).toBe(true);
    expect(isFaucetBusy({ kind: "refused", reason: "anything", code: "MARGIN_NOT_MET" })).toBe(true);
    expect(isFaucetBusy({ kind: "refused", reason: "nonce", code: "INVALID_SIGNATURE" })).toBe(false);
    expect(isFaucetBusy({ kind: "refused", reason: "pool", code: "BALANCE_NOT_COVERED" })).toBe(false);
    expect(isFaucetBusy({ kind: "refused", reason: "pool", code: "POOL_FULL" })).toBe(false);
  });

  it("reads the reason when the node gives no code", () => {
    expect(isFaucetBusy({ kind: "refused", reason: "nonce 6 is expired", code: undefined })).toBe(true);
    expect(isFaucetBusy({ kind: "refused", reason: "the pool holds a transaction of this account", code: undefined })).toBe(true);
    expect(isFaucetBusy({ kind: "refused", reason: "price and priority must be 10% higher to replace", code: undefined })).toBe(true);
    expect(isFaucetBusy({ kind: "refused", reason: "the signature does not verify", code: undefined })).toBe(false);
    expect(isFaucetBusy({ kind: "refused", reason: "the balance does not cover it", code: undefined })).toBe(false);
  });
});
