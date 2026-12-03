import { describe, expect, it } from "vitest";

import { MAX_CHANGES_KEPT, balanceChange, withChange, withSnapshot } from "./balanceHistory";

describe("balanceChange", () => {
  it("is nothing for a first read or an unchanged account", () => {
    const read = { balance: "1000", nonce: 3, height: 10 };
    expect(balanceChange(undefined, read, 0)).toBeUndefined();
    expect(balanceChange(read, { ...read, height: 11 }, 0)).toBeUndefined();
  });

  it("records a payment out with its exact delta and the nonce move", () => {
    const change = balanceChange(
      { balance: "1000000000000000", nonce: 3, height: 10 },
      { balance: "999999999643904", nonce: 4, height: 11 },
      1_700_000_000_000,
    );
    expect(change).toEqual({
      height: 11,
      heightBefore: 10,
      delta: "-356096",
      balance: "999999999643904",
      nonceBefore: 3,
      nonceAfter: 4,
      seenAt: 1_700_000_000_000,
    });
  });

  it("keeps the hash of the tip that showed the change, when the read names it", () => {
    const change = balanceChange(
      { balance: "10", nonce: 0, height: 4 },
      { balance: "15", nonce: 0, height: 5, hash: "0xbeef" },
      7,
    );
    expect(change?.blockHash).toBe("0xbeef");
    expect(balanceChange({ balance: "10", nonce: 0, height: 4 }, { balance: "15", nonce: 0, height: 5 }, 7)).not.toHaveProperty(
      "blockHash",
    );
  });

  it("records a payment in, which leaves the nonce as it was", () => {
    const change = balanceChange(
      { balance: "5", nonce: 0, height: 10 },
      { balance: "250005", nonce: 0, height: 12 },
      7,
    );
    expect(change?.delta).toBe("250000");
    expect(change?.height).toBe(12);
  });

  it("computes deltas beyond 2^53 exactly", () => {
    const change = balanceChange(
      { balance: "340282366920938463463374607431768211455", nonce: 0, height: 1 },
      { balance: "1", nonce: 0, height: 2 },
      0,
    );
    expect(change?.delta).toBe("-340282366920938463463374607431768211454");
  });
});

describe("withSnapshot", () => {
  it("applies a read of the same or a newer tip, with its change", () => {
    const first = withSnapshot(undefined, { balance: "100", nonce: 0, height: 10 }, 1);
    expect(first).toEqual({ last: { balance: "100", nonce: 0, height: 10 }, changes: [] });
    const second = withSnapshot(first, { balance: "150", nonce: 0, height: 12 }, 2);
    expect(second?.last).toEqual({ balance: "150", nonce: 0, height: 12 });
    expect(second?.changes.map((change) => [change.height, change.delta])).toEqual([[12, "50"]]);
  });

  it("takes a read at a lower tip as the account now is, and records no change", () => {
    // A devnet that started over, or a reorganization to a shorter chain.
    const before = withSnapshot(
      withSnapshot(undefined, { balance: "100", nonce: 0, height: 11 }, 1),
      { balance: "150", nonce: 1, height: 12 },
      2,
    );
    const after = withSnapshot(before, { balance: "1000000000000000", nonce: 0, height: 3 }, 3);
    expect(after).toEqual({
      last: { balance: "1000000000000000", nonce: 0, height: 3 },
      changes: before.changes,
    });
    expect(after.changes.map((change) => [change.height, change.delta])).toEqual([[12, "50"]]);
  });
});

describe("withChange", () => {
  it("puts the newest first and keeps a bounded list", () => {
    let changes: ReturnType<typeof withChange> = [];
    for (let height = 1; height <= MAX_CHANGES_KEPT + 5; height++) {
      changes = withChange(changes, {
        height,
        heightBefore: height - 1,
        delta: "1",
        balance: String(height),
        nonceBefore: 0,
        nonceAfter: 0,
        seenAt: height,
      });
    }
    expect(changes).toHaveLength(MAX_CHANGES_KEPT);
    expect(changes[0]?.height).toBe(MAX_CHANGES_KEPT + 5);
    expect(changes.at(-1)?.height).toBe(6);
  });
});
