import { describe, expect, it } from "vitest";

import { activityOf, ownRowHashes } from "./activity";
import type { BalanceChange } from "./balanceHistory";
import type { SentTransaction } from "./sentLog";

const me = "0xaa";

function sent({ to, ...overrides }: Partial<SentTransaction> & { to?: string }): SentTransaction {
  const amount = overrides.amount ?? "1000";
  return {
    kind: "transfer",
    hash: "0x01",
    fromLabel: "My account 1",
    from: me,
    nonce: 3,
    transfers: [{ to: to ?? "0xbb", amount }],
    amount,
    gas: 53_048,
    maxFee: "106096",
    sentAt: 100,
    signingMs: 260,
    answer: { kind: "accepted", hash: "0x01", where: "pool" },
    status: undefined,
    ...overrides,
  };
}

function change(overrides: Partial<BalanceChange>): BalanceChange {
  return {
    height: 12,
    heightBefore: 11,
    delta: "-107096",
    balance: "0",
    nonceBefore: 3,
    nonceAfter: 4,
    seenAt: 200,
    ...overrides,
  };
}

describe("activityOf", () => {
  it("takes a nonce move as this browser's transfer when it sent one at that nonce", () => {
    const items = activityOf(me, [sent({})], [change({})]);
    expect(items.map((item) => item.kind)).toEqual(["sent"]);
  });

  it("points out a nonce move from somewhere else, even at the nonce of a refused send", () => {
    const refused = sent({ answer: { kind: "refused", reason: "nonce 3 is ahead", code: "NONCE_AHEAD" } });
    const items = activityOf(me, [refused], [change({})]);
    expect(items.map((item) => item.kind)).toEqual(["elsewhere", "sent"]);
  });

  it("counts a send whose answer was lost as this browser's", () => {
    const lost = sent({ answer: { kind: "unconfirmed", hash: "0x01", reason: "Failed to fetch" } });
    expect(activityOf(me, [lost], [change({})]).map((item) => item.kind)).toEqual(["sent"]);
  });

  it("shows a mint once, as a mint, not again as an amount received in its block", () => {
    const mint = sent({
      kind: "mint",
      from: "0xfaucet",
      to: me,
      amount: "1000000000",
      status: { kind: "included", blockHash: "0xff", height: 12, position: 0, depth: 1 },
    });
    const items = activityOf(me, [mint], [change({ delta: "1000000000", nonceBefore: 0, nonceAfter: 0 })]);
    expect(items.map((item) => item.kind)).toEqual(["minted"]);
  });

  it("shows an amount received from someone else, newest first", () => {
    const items = activityOf(
      me,
      [sent({ sentAt: 50 })],
      [
        change({ delta: "250000", nonceBefore: 4, nonceAfter: 4, height: 13, seenAt: 300 }),
        change({ seenAt: 200 }),
      ],
    );
    expect(items.map((item) => [item.kind, item.at])).toEqual([
      ["received", 300],
      ["sent", 50],
    ]);
  });

  it("lists only this account's transfers and mints", () => {
    const other = sent({ from: "0xcc", hash: "0x02" });
    const mintToOther = sent({ kind: "mint", from: "0xfaucet", to: "0xcc", hash: "0x03" });
    expect(activityOf(me, [other, mintToOther], [])).toEqual([]);
  });
  it("leaves out a change that moved the nonce back, as undoing a block does", () => {
    const undone = change({ delta: "107096", nonceBefore: 4, nonceAfter: 3, height: 13 });
    expect(activityOf(me, [], [undone])).toEqual([]);
  });
  it("shows what a block paid in beside this browser's transfer, net of the transfer's fee", () => {
    // 1,000 out, a fee of 57,096 out, and 150,000 in from someone else: +91,904 in all. Nonce 3
    // is this browser's transfer, so what shows is the 150,000 net of the fee.
    const items = activityOf(me, [sent({})], [change({ delta: "91904" })]);
    expect(items).toEqual([
      {
        kind: "received",
        at: 200,
        change: change({ delta: "91904" }),
        amount: "92904",
        besideMyTransfer: true,
      },
      { kind: "sent", at: 100, entry: sent({}) },
    ]);
  });

  it("takes a mint out of a block that also paid in something else", () => {
    const mint = sent({
      kind: "mint",
      from: "0xfaucet",
      to: me,
      amount: "1000000000",
      status: { kind: "included", blockHash: "0xff", height: 12, position: 0, depth: 1 },
    });
    const both = change({ delta: "1000250000", nonceBefore: 0, nonceAfter: 0 });
    const items = activityOf(me, [mint], [both]);
    expect(items.map((item) => (item.kind === "received" ? [item.kind, item.amount] : [item.kind]))).toEqual([
      ["received", "250000"],
      ["minted"],
    ]);
  });
  it("points out a nonce move at the nonce of a send the node no longer knows", () => {
    const dropped = sent({ status: { kind: "unknown" } });
    expect(activityOf(me, [dropped], [change({})]).map((item) => item.kind)).toEqual(["elsewhere", "sent"]);
  });

  it("takes the newer of two sends at one nonce as the one that used it", () => {
    const older = sent({ hash: "0x01", amount: "1000", sentAt: 50 });
    const retry = sent({ hash: "0x02", amount: "5000", sentAt: 60 });
    // 5,000 out, a fee of 57,096 out and 150,000 in: what shows is 150,000 net of the fee.
    const expected = {
      kind: "received",
      at: 200,
      change: change({ delta: "87904" }),
      amount: "92904",
      besideMyTransfer: true,
    };
    expect(activityOf(me, [retry, older], [change({ delta: "87904" })])[0]).toEqual(expected);
    // Whichever order the log holds them in.
    expect(activityOf(me, [older, retry], [change({ delta: "87904" })])[0]).toEqual(expected);
  });
  it("nets every one of this browser's transfers in a change that moved several nonces", () => {
    // Reads skipped a block: transfers at nonces 3 and 4 (1,000 and 2,000, fees 57,096 each) and
    // 250,000 in, all in one change.
    const first = sent({ hash: "0x01", nonce: 3, amount: "1000", sentAt: 50 });
    const second = sent({ hash: "0x02", nonce: 4, amount: "2000", sentAt: 60 });
    const both = change({ delta: "132808", nonceBefore: 3, nonceAfter: 5 });
    expect(activityOf(me, [second, first], [both])[0]).toEqual({
      kind: "received",
      at: 200,
      change: both,
      amount: "135808",
      besideMyTransfer: true,
    });
  });

  it("shows a change that moved several nonces as from somewhere else when one is not this browser's", () => {
    const mineAtThree = sent({ nonce: 3 });
    const items = activityOf(me, [mineAtThree], [change({ delta: "-500000", nonceBefore: 3, nonceAfter: 5 })]);
    expect(items.map((item) => item.kind)).toEqual(["elsewhere", "sent"]);
  });

  it("takes a mint out of the first change seen after its block, when reads skipped that block", () => {
    const mint = sent({
      kind: "mint",
      from: "0xfaucet",
      to: me,
      amount: "1000000000",
      status: { kind: "included", blockHash: "0xff", height: 12, position: 0, depth: 3 },
    });
    // The mint landed in block 12; the next read was at 14, and block 13 also paid in 250,000.
    const earlier = change({ delta: "40", nonceBefore: 0, nonceAfter: 0, height: 9, heightBefore: 8, seenAt: 150 });
    const later = change({ delta: "1000250000", nonceBefore: 0, nonceAfter: 0, height: 14, heightBefore: 9 });
    const items = activityOf(me, [mint], [later, earlier]);
    expect(items.map((item) => (item.kind === "received" ? [item.kind, item.amount] : [item.kind]))).toEqual([
      ["received", "250000"],
      ["received", "40"],
      ["minted"],
    ]);
  });

  it("takes a mint out of no change when the change that held it is no longer kept", () => {
    const mint = sent({
      kind: "mint",
      from: "0xfaucet",
      to: me,
      amount: "1000000000",
      status: { kind: "included", blockHash: "0xff", height: 12, position: 0, depth: 30 },
    });
    // The change of blocks 12 and before was dropped; the oldest kept one starts after block 13.
    const kept = change({ delta: "250000", nonceBefore: 0, nonceAfter: 0, height: 14, heightBefore: 13 });
    const items = activityOf(me, [mint], [kept]);
    expect(items.map((item) => (item.kind === "received" ? [item.kind, item.amount] : [item.kind]))).toEqual([
      ["received", "250000"],
      ["minted"],
    ]);
  });

  it("shows a change from a replaced tip block as such, and takes no mint out of it", () => {
    const mint = sent({
      kind: "mint",
      from: "0xfaucet",
      to: me,
      amount: "1000000000",
      status: { kind: "included", blockHash: "0xfe", height: 12, position: 0, depth: 1 },
    });
    // The read at 12 saw the mint; then block 12 was replaced by one that also paid in 250,000.
    const first = change({ delta: "1000000000", nonceBefore: 0, nonceAfter: 0, height: 12, heightBefore: 10 });
    const replaced = change({
      delta: "250000",
      nonceBefore: 0,
      nonceAfter: 0,
      height: 12,
      heightBefore: 12,
      seenAt: 300,
    });
    expect(activityOf(me, [mint], [replaced, first])).toEqual([
      { kind: "replaced", at: 300, change: replaced },
      { kind: "minted", at: 100, entry: mint },
    ]);
  });

  it("takes a mint out of the change that first showed it, not a later one after a restart", () => {
    const mint = sent({
      kind: "mint",
      from: "0xfaucet",
      to: me,
      amount: "1000000000",
      status: { kind: "included", blockHash: "0xff", height: 12, position: 0, depth: 1 },
    });
    // The mint came in at block 12. The devnet then started over: the next change runs from a
    // read at 3 to block 13, and holds only 250,000 from someone else.
    const first = change({ delta: "1000000000", nonceBefore: 0, nonceAfter: 0, height: 12, heightBefore: 10 });
    const afterRestart = change({
      delta: "250000",
      nonceBefore: 0,
      nonceAfter: 0,
      height: 13,
      heightBefore: 3,
      seenAt: 400,
    });
    expect(activityOf(me, [mint], [afterRestart, first]).map((item) => (item.kind === "received" ? [item.kind, item.amount] : [item.kind]))).toEqual([
      ["received", "250000"],
      ["minted"],
    ]);
  });

  it("takes a mint out of no change seen before it was sent", () => {
    const mint = sent({
      kind: "mint",
      from: "0xfaucet",
      to: me,
      amount: "1000000000",
      sentAt: 100,
      status: { kind: "included", blockHash: "0xff", height: 12, position: 0, depth: 1 },
    });
    // An old chain's change at 12 seen before the mint, then the new chain's change holding it.
    const oldChain = change({ delta: "40", nonceBefore: 0, nonceAfter: 0, height: 12, heightBefore: 10, seenAt: 50 });
    const newChain = change({ delta: "1000000000", nonceBefore: 0, nonceAfter: 0, height: 13, heightBefore: 3 });
    expect(activityOf(me, [mint], [newChain, oldChain]).map((item) => (item.kind === "received" ? [item.kind, item.amount] : [item.kind]))).toEqual([
      ["minted"],
      ["received", "40"],
    ]);
  });
});

describe("ownRowHashes", () => {
  it("names the account's sends and mints, not another account's transfer into it", () => {
    const mine = sent({ hash: "0x01", from: me, to: "0xbb" });
    const minted = sent({ kind: "mint", hash: "0x02", from: "0xfa", to: me });
    const fromMyOtherAccount = sent({ hash: "0x03", from: "0xcc", to: me });
    const mintForAnother = sent({ kind: "mint", hash: "0x04", from: "0xfa", to: "0xcc" });
    expect(ownRowHashes([mine, minted, fromMyOtherAccount, mintForAnother], me)).toEqual(new Set(["0x01", "0x02"]));
  });
});
