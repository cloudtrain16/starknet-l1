import { describe, expect, it } from "vitest";

import {
  MAX_SENT_KEPT,
  type SentTransaction,
  describeSent,
  isOpen,
  mergeSentLogs,
  withSent,
  withStatuses,
} from "./sentLog";

function sent(hash: string, overrides: Partial<SentTransaction> = {}): SentTransaction {
  return {
    kind: "transfer",
    hash,
    fromLabel: "Account 500",
    from: "0xaa",
    nonce: 3,
    to: "0xbb",
    amount: "1000",
    gas: 53_048,
    maxFee: "106096",
    sentAt: 0,
    signingMs: 260,
    answer: { kind: "accepted", hash, where: "pool" },
    status: undefined,
    ...overrides,
  };
}

describe("isOpen", () => {
  it("keeps asking until a block includes it or the node no longer knows it", () => {
    expect(isOpen(sent("0x1"))).toBe(true);
    expect(isOpen(sent("0x1", { status: { kind: "pool", priceBelowBase: false } }))).toBe(true);
    expect(isOpen(sent("0x1", { status: { kind: "waiting" } }))).toBe(true);
    // Dropped from the pool, or a devnet that started over: it no longer holds the next one back.
    expect(isOpen(sent("0x1", { status: { kind: "unknown" } }))).toBe(false);
    expect(
      isOpen(
        sent("0x1", {
          status: { kind: "included", blockHash: "0xff", height: 12, position: 0, depth: 1 },
        }),
      ),
    ).toBe(false);
  });

  it("asks about a transaction whose answer was lost, as about an accepted one", () => {
    const lost = { kind: "unconfirmed", hash: "0x1", reason: "Failed to fetch" } as const;
    expect(isOpen(sent("0x1", { answer: lost }))).toBe(true);
    expect(describeSent(sent("0x1", { answer: lost }))).toBe(
      "Sent, but the node's answer was lost (Failed to fetch). Asking for its status",
    );
    expect(isOpen(sent("0x1", { answer: lost, status: { kind: "unknown" } }))).toBe(false);
  });

  it("never asks about a refused transaction", () => {
    expect(isOpen(sent("0x1", { answer: { kind: "refused", reason: "nonce", code: undefined } }))).toBe(
      false,
    );
  });
});

describe("withStatuses", () => {
  it("applies statuses by hash and leaves the rest", () => {
    const log = [sent("0x1"), sent("0x2")];
    const updated = withStatuses(log, new Map([["0x2", { kind: "waiting" } as const]]));
    expect(updated[0]?.status).toBeUndefined();
    expect(updated[1]?.status).toEqual({ kind: "waiting" });
  });
});

describe("withSent", () => {
  it("puts the newest first and keeps a bounded log", () => {
    let log: SentTransaction[] = [];
    for (let index = 0; index < MAX_SENT_KEPT + 3; index++) {
      log = withSent(log, sent(`0x${index}`));
    }
    expect(log).toHaveLength(MAX_SENT_KEPT);
    expect(log[0]?.hash).toBe(`0x${MAX_SENT_KEPT + 2}`);
  });
});

describe("describeSent", () => {
  it("says where the transaction is, in words", () => {
    expect(describeSent(sent("0x1"))).toBe("In the pool, waiting for a block");
    expect(describeSent(sent("0x1", { status: { kind: "pool", priceBelowBase: true } }))).toBe(
      "In the pool; its price is below the next base price, so it waits for the base price to fall",
    );
    expect(
      describeSent(
        sent("0x1", { status: { kind: "included", blockHash: "0xff", height: 18442, position: 3, depth: 1 } }),
      ),
    ).toBe("In block 18,442");
    expect(
      describeSent(
        sent("0x1", { status: { kind: "included", blockHash: "0xff", height: 18442, position: 3, depth: 4 } }),
      ),
    ).toBe("In block 18,442, 4 deep");
    expect(
      describeSent(sent("0x1", { answer: { kind: "refused", reason: "nonce 6 is expired", code: "NONCE_EXPIRED" } })),
    ).toBe("Refused: nonce 6 is expired");
  });
});

describe("mergeSentLogs", () => {
  it("keeps what another tab sent after this one loaded, newest first", () => {
    const older = sent("0x1", { sentAt: 10 });
    const sentInOtherTab = sent("0x2", { sentAt: 20 });
    const sentHere = sent("0x3", { sentAt: 30 });
    expect(mergeSentLogs([sentInOtherTab, older], [sentHere, older])).toEqual([sentHere, sentInOtherTab, older]);
  });

  it("keeps this tab's entry where both hold one", () => {
    const stored = sent("0x1", { sentAt: 10 });
    const held = sent("0x1", {
      sentAt: 10,
      status: { kind: "included", blockHash: "0xff", height: 12, position: 0, depth: 1 },
    });
    expect(mergeSentLogs([stored], [held])).toEqual([held]);
  });

  it("keeps at most the log's bound", () => {
    const stored = Array.from({ length: MAX_SENT_KEPT }, (_, index) => sent(`0xa${index}`, { sentAt: index }));
    const held = [sent("0xnew", { sentAt: MAX_SENT_KEPT })];
    const merged = mergeSentLogs(stored, held);
    expect(merged).toHaveLength(MAX_SENT_KEPT);
    expect(merged[0]?.hash).toBe("0xnew");
    expect(merged.at(-1)?.hash).toBe("0xa1");
  });
});

describe("describeSent before the first status read", () => {
  it("says where the node put an accepted transaction", () => {
    expect(describeSent(sent("0x1"))).toBe("In the pool, waiting for a block");
    expect(describeSent(sent("0x1", { answer: { kind: "accepted", hash: "0x1", where: "waiting" } }))).toBe(
      "Held by the node, not in the pool",
    );
    expect(describeSent(sent("0x1", { answer: { kind: "accepted", hash: "0x1", where: "included" } }))).toBe(
      "In a block",
    );
  });
});
