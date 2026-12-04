import { describe, expect, it } from "vitest";

import {
  MAX_SENT_KEPT,
  type SentTransaction,
  describeSent,
  isOpen,
  mergeSentLogs,
  normalizeSentLog,
  recipientsOf,
  sentState,
  withSent,
  withStatuses,
} from "./sentLog";

function sent(hash: string, { to, ...overrides }: Partial<SentTransaction> & { to?: string } = {}): SentTransaction {
  const amount = overrides.amount ?? "1000";
  return {
    kind: "transfer",
    hash,
    fromLabel: "Account 500",
    from: "0xaa",
    nonce: 3,
    transfers: [{ to: to ?? "0xbb", amount }],
    amount,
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

  it("keeps one entry for a transaction sent twice, which has one hash", () => {
    const included = { kind: "included", blockHash: "0xff", height: 119, position: 0, depth: 1 } as const;
    const first = sent("0x1", { sentAt: 10, status: included });
    const other = sent("0x2", { sentAt: 20 });
    // The same transfer at the same nonce, signed again: the node answers with where it is.
    const again = sent("0x1", { sentAt: 30, answer: { kind: "accepted", hash: "0x1", where: "included" } });
    // The newer answer wins, with its status: the poll reads where the transaction is again.
    expect(withSent([other, first], again)).toEqual([
      other,
      { ...first, answer: { kind: "accepted", hash: "0x1", where: "included" }, status: undefined },
    ]);
  });

  it("keeps an accepted send's answer and status when its second send is lost", () => {
    const first = sent("0x1", { sentAt: 10, status: { kind: "pool", priceBelowBase: false } });
    const lost = sent("0x1", { sentAt: 30, answer: { kind: "unconfirmed", hash: "0x1", reason: "Failed to fetch" } });
    expect(withSent([first], lost)).toEqual([first]);
  });

  it("keeps an accepted send's answer and status when its second send is refused", () => {
    const first = sent("0x1", { sentAt: 10, status: { kind: "pool", priceBelowBase: false } });
    const refused = sent("0x1", {
      sentAt: 30,
      answer: { kind: "refused", reason: "the pool is full (POOL_FULL)", code: "POOL_FULL" },
    });
    expect(withSent([first], refused)).toEqual([first]);
  });

  it("opens a send the poll had closed when its resend is accepted or lost", () => {
    // Dropped from the pool, then sent again and accepted.
    const dropped = sent("0x1", { sentAt: 10, status: { kind: "unknown" } });
    const accepted = sent("0x1", { sentAt: 30 });
    const [reopened] = withSent([dropped], accepted);
    expect(reopened).toEqual({ ...dropped, status: undefined });
    expect(isOpen(reopened as SentTransaction)).toBe(true);

    // Refused, then sent again and its answer lost: the node may hold it.
    const refused = sent("0x1", {
      sentAt: 10,
      answer: { kind: "refused", reason: "the pool is full (POOL_FULL)", code: "POOL_FULL" },
    });
    const lost = sent("0x1", { sentAt: 30, answer: { kind: "unconfirmed", hash: "0x1", reason: "Failed to fetch" } });
    const [retried] = withSent([refused], lost);
    expect(retried).toEqual({ ...refused, answer: lost.answer, status: undefined });
    expect(isOpen(retried as SentTransaction)).toBe(true);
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

  it("holds a transaction once, at its first send time, though a log holds it twice", () => {
    const included = { kind: "included", blockHash: "0xff", height: 119, position: 0, depth: 1 } as const;
    const firstSend = sent("0x1", { sentAt: 10, status: included });
    const secondSend = sent("0x1", { sentAt: 30, status: included });
    const other = sent("0x2", { sentAt: 20 });
    expect(mergeSentLogs([secondSend, other, firstSend], [])).toEqual([other, { ...secondSend, sentAt: 10 }]);
  });

  it("keeps the accepted copy of a transaction a log holds refused, then accepted", () => {
    const refused = sent("0x1", {
      sentAt: 10,
      answer: { kind: "refused", reason: "the pool is full (POOL_FULL)", code: "POOL_FULL" },
    });
    const accepted = sent("0x1", { sentAt: 30, status: { kind: "pool", priceBelowBase: false } });
    // Stored newest first, as `withSent` used to write it: the refused copy comes last.
    expect(mergeSentLogs([accepted, refused], [])).toEqual([{ ...accepted, sentAt: 10 }]);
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

describe("sentState", () => {
  const included = { kind: "included", blockHash: "0xff", height: 18442, position: 3, depth: 2 } as const;

  it("names the pill and the place for each status", () => {
    expect(sentState(sent("0x1", { status: included }), 4)).toEqual({
      pill: "Included",
      inFlight: false,
      where: "block 18,442",
      note: undefined,
    });
    expect(sentState(sent("0x1"), 3)).toEqual({ pill: "Pending", inFlight: true, where: "in the pool", note: undefined });
    expect(sentState(sent("0x1", { status: { kind: "pool", priceBelowBase: true } }), 3).note).toBe(
      "Its price is below the next base price, so it waits for the base price to fall.",
    );
    expect(sentState(sent("0x1", { status: { kind: "waiting" } }), 3).pill).toBe("Waiting");
    expect(sentState(sent("0x1", { answer: { kind: "accepted", hash: "0x1", where: "included" } }), 3)).toEqual({
      pill: "Included",
      inFlight: false,
      where: "in a block",
      note: undefined,
    });
  });

  it("is Replaced once the sender's nonce passed it, and Unknown before", () => {
    const unknown = sent("0x1", { nonce: 3, status: { kind: "unknown" } });
    expect(sentState(unknown, 4)).toEqual({
      pill: "Replaced",
      inFlight: false,
      where: "not included",
      note: "Nonce 3 went to another transaction, so this one can never be included. Nothing was charged for it.",
    });
    expect(sentState(unknown, 3).pill).toBe("Unknown");
    expect(sentState(unknown, undefined).pill).toBe("Unknown");
  });

  it("says a refusal and a lost answer", () => {
    expect(
      sentState(sent("0x1", { answer: { kind: "refused", reason: "the pool is full (POOL_FULL)", code: "POOL_FULL" } }), 3),
    ).toEqual({ pill: "Refused", inFlight: false, where: "refused", note: "The node refused it: the pool is full (POOL_FULL)." });
    const lost = sent("0x1", { answer: { kind: "unconfirmed", hash: "0x1", reason: "Failed to fetch" } });
    expect(sentState(lost, 3)).toEqual({
      pill: "Unconfirmed",
      inFlight: true,
      where: "answer lost",
      note: "The node's answer was lost (Failed to fetch). The wallet asks for its status at each block.",
    });
    // Once a status is read, the lost answer no longer matters.
    expect(sentState({ ...lost, status: included }, 4).pill).toBe("Included");
  });
});

describe("normalizeSentLog", () => {
  it("turns an entry stored with one recipient into its one transfer, and keeps a new one as it is", () => {
    const { transfers: _transfers, ...withoutTransfers } = sent("0x1", { amount: "250000" });
    const old = { ...withoutTransfers, to: "0xbb" };
    const current = sent("0x2", { transfers: [{ to: "0xcc", amount: "1" }, { to: "0xdd", amount: "2" }], amount: "3" });
    expect(normalizeSentLog([old, current])).toEqual([
      { ...withoutTransfers, transfers: [{ to: "0xbb", amount: "250000" }] },
      current,
    ]);
  });

  it("reads anything that is not a list as an empty log", () => {
    expect(normalizeSentLog(undefined)).toEqual([]);
    expect(normalizeSentLog({ hash: "0x1" })).toEqual([]);
  });
});

describe("recipientsOf", () => {
  it("names each recipient once, in the order the transfers first name it", () => {
    const entry = sent("0x1", {
      transfers: [
        { to: "0xcc", amount: "1" },
        { to: "0xbb", amount: "2" },
        { to: "0xcc", amount: "3" },
      ],
      amount: "6",
    });
    expect(recipientsOf(entry)).toEqual(["0xcc", "0xbb"]);
  });
});
