import { describe, expect, it } from "vitest";

import {
  BLOCKS_PER_LOOKUP,
  blockStats,
  changeHeights,
  lookupIncoming,
  replacesHeld,
  chainWindow,
  heightsToRead,
  inWindow,
  summarize,
  tipHealth,
  touches,
  transfersTo,
  withBlocks,
} from "./chain";
import type { BlockInfo, BlockTx } from "./nodeApi";

const me = "0x" + "aa".repeat(32);
const other = "0x" + "bb".repeat(32);
const faucet = "0x" + "fa".repeat(32);

function hashOf(height: number, branch = "0"): string {
  return "0x" + branch + height.toString(16).padStart(63, "0");
}

function tx(hash: string, sender: string, transfers: [string, string][], nonce = 0): BlockTx {
  return {
    hash,
    sender,
    nonce,
    price: "2",
    priority: "1",
    transfers: transfers.map(([recipient, amount]) => ({ recipient, amount })),
  };
}

/** Block `height` of `branch`, 10 s after its parent, holding `transactions`. */
function block(height: number, transactions: BlockTx[] | undefined = [], branch = "0", parentBranch = branch): BlockInfo {
  return {
    hash: hashOf(height, branch),
    height,
    parentHash: hashOf(height - 1, parentBranch),
    timestamp: 1_000 + height * 10,
    gas: 53_048 * (transactions?.length ?? 0),
    basePrice: "3",
    rewardAddress: "0x" + "00".repeat(31) + "01",
    txHashes: transactions?.map((transaction) => transaction.hash) ?? [],
    transactions,
  };
}

function held(...blocks: BlockInfo[]): Map<number, BlockInfo> {
  return new Map(blocks.map((each) => [each.height, each]));
}

describe("chainWindow", () => {
  it("takes the linked blocks from the tip down, lowest first, at most the window", () => {
    const blocks = held(...[1, 2, 3, 4, 5].map((height) => block(height)));
    expect(chainWindow(blocks, { hash: hashOf(5), height: 5 }, 3).map((each) => each.height)).toEqual([3, 4, 5]);
  });

  it("stops below a block that is not the parent of the one above, and below a gap", () => {
    // Block 3 was replaced: the held 3 is the old branch's, and 4 names the new one.
    const reorged = held(block(2), block(3), block(4, [], "0", "1"), block(5));
    expect(chainWindow(reorged, { hash: hashOf(5), height: 5 }).map((each) => each.height)).toEqual([4, 5]);
    const gap = held(block(2), block(4), block(5));
    expect(chainWindow(gap, { hash: hashOf(5), height: 5 }).map((each) => each.height)).toEqual([4, 5]);
  });

  it("is empty when the held tip is another block", () => {
    expect(chainWindow(held(block(5)), { hash: hashOf(5, "1"), height: 5 })).toEqual([]);
  });
});

describe("heightsToRead", () => {
  it("reads only the new tip when the blocks below it are held", () => {
    const blocks = held(...[1, 2, 3, 4, 5].map((height) => block(height)));
    expect(heightsToRead(blocks, { hash: hashOf(6), height: 6 }, 5)).toEqual([6]);
    expect(heightsToRead(blocks, { hash: hashOf(5), height: 5 }, 5)).toEqual([]);
  });

  it("reads a block that does not link to the one above it, and every gap, never below 0", () => {
    // Block 4 was replaced: the held 4 is the old branch's, and 5 names the new one.
    const reorged = held(block(2), block(3), { ...block(4), hash: hashOf(4, "9") }, block(5));
    // Every held block below the replaced one may be the old branch's: all of them in one batch.
    expect(heightsToRead(reorged, { hash: hashOf(5), height: 5 }, 5)).toEqual([4, 3, 2, 1]);
    expect(heightsToRead(held(block(4), block(5)), { hash: hashOf(6), height: 6 }, 5)).toEqual([6, 3, 2]);
    expect(heightsToRead(new Map(), { hash: hashOf(2), height: 2 }, 20)).toEqual([2, 1, 0]);
  });
});

describe("withBlocks", () => {
  it("takes the newer block at a height and keeps only the heights asked for", () => {
    const merged = withBlocks(held(block(1), block(2), block(3)), held(block(3, [], "1")), (height) => height !== 2);
    expect([...merged.keys()].sort()).toEqual([1, 3]);
    expect(merged.get(3)?.hash).toBe(hashOf(3, "1"));
  });
});

describe("summarize", () => {
  it("gives the pace, throughput, fill, busiest block and longest gap", () => {
    const window = [
      block(10, [tx("0x01", other, [[me, "1"]])]),
      block(11, [tx("0x02", other, [[me, "1"]]), tx("0x03", me, [[other, "5"]])]),
      { ...block(12, [tx("0x04", other, [[me, "1"]])]), timestamp: 1_000 + 12 * 10 + 20 },
    ];
    // Span 40 s over 2 intervals; 3 transactions in blocks 11 and 12.
    expect(summarize(window, 1_000_000)).toEqual({
      numIntervals: 2,
      avgIntervalSecs: 20,
      txPerSec: 3 / 40,
      txsInSpan: 3,
      avgFill: (53_048 * 4) / 3 / 1_000_000,
      busiest: window[1],
      longestGap: { block: window[2], secs: 30 },
    });
  });

  it("leaves genesis, whose timestamp is fixed, out of the pace", () => {
    // A chain started today: genesis carries a timestamp from long before.
    const genesis = { ...block(0), timestamp: 5 };
    const window = [genesis, block(1, [tx("0x01", other, [[me, "1"]])]), block(2, [tx("0x02", other, [[me, "1"]])])];
    expect(summarize(window, undefined)).toEqual({
      numIntervals: 1,
      avgIntervalSecs: 10,
      txPerSec: 1 / 10,
      txsInSpan: 1,
      avgFill: undefined,
      busiest: window[2],
      longestGap: { block: window[2], secs: 10 },
    });
    expect(blockStats(window[1] as BlockInfo, genesis).intervalSecs).toBeUndefined();
  });

  it("has no pace or fill it cannot measure", () => {
    expect(summarize([block(3)], undefined)).toEqual({
      numIntervals: 0,
      avgIntervalSecs: undefined,
      txPerSec: undefined,
      txsInSpan: 0,
      avgFill: undefined,
      busiest: block(3),
      longestGap: undefined,
    });
    expect(summarize([], 1_000).busiest).toBeUndefined();
  });
});

describe("blockStats", () => {
  it("counts transfers and senders, burns gas times the base price, and sums the amounts", () => {
    const parent = block(6);
    const stats = blockStats(
      block(7, [tx("0x01", other, [[me, "100"], [faucet, "20"]]), tx("0x02", other, [[me, "3"]], 1), tx("0x03", me, [[other, "4"]])]),
      parent,
    );
    expect(stats).toEqual({
      txs: 3,
      transfers: 4,
      senders: 2,
      intervalSecs: 10,
      burned: 53_048n * 3n * 3n,
      valueMoved: 127n,
    });
  });

  it("leaves out what needs the bodies or the parent", () => {
    const withoutBodies = { ...block(7, [tx("0x01", other, [[me, "1"]])]), transactions: undefined };
    expect(blockStats(withoutBodies, block(6, [], "1"))).toEqual({
      txs: 1,
      transfers: undefined,
      senders: undefined,
      intervalSecs: undefined,
      burned: 53_048n * 3n,
      valueMoved: undefined,
    });
  });
});

describe("touches", () => {
  it("is true for a block with a transaction from, to, or sent by the account", () => {
    const fromMe = block(3, [tx("0x01", me, [[other, "1"]])]);
    const toMe = block(4, [tx("0x02", other, [[me, "1"]])]);
    const neither = block(5, [tx("0x03", other, [[faucet, "1"]])]);
    expect([fromMe, toMe, neither].map((each) => touches(each, me, new Set()))).toEqual([true, true, false]);
    expect(touches({ ...neither, transactions: undefined }, me, new Set(["0x03"]))).toBe(true);
  });
});

describe("tipHealth", () => {
  it("is late past three intervals, and down while the node does not answer", () => {
    expect(tipHealth(1_000, 1_030_000, 10, true)).toBe("ok");
    expect(tipHealth(1_000, 1_031_000, 10, true)).toBe("late");
    expect(tipHealth(1_000, 1_001_000, 10, false)).toBe("down");
    // Before the first tip read nothing has failed yet.
    expect(tipHealth(undefined, 1_001_000, 10, true)).toBe("starting");
    expect(tipHealth(undefined, 1_001_000, 10, false)).toBe("down");
    expect(tipHealth(1_000, 9_999_000, undefined, true)).toBe("ok");
  });
});

describe("transfersTo", () => {
  it("finds the transfers to the account, oldest first, leaving out its own sends", () => {
    const blocks = [
      block(9, [tx("0x09", other, [[faucet, "7"], [me, "250"]]), tx("0x0a", me, [[me, "1"]])]),
      block(8, [tx("0x08", faucet, [[me, "1000"]]), tx("0x07", other, [[me, "3"]])]),
    ];
    expect(transfersTo(blocks, me, new Set(["0x08"]))).toEqual([
      { txHash: "0x07", sender: other, amount: "3", height: 8, position: 1 },
      { txHash: "0x09", sender: other, amount: "250", height: 9, position: 0 },
    ]);
  });
});

describe("changeHeights", () => {
  it("names the blocks after heightBefore up to height, and none for a change over too many", () => {
    expect(changeHeights({ heightBefore: 7, height: 9 })).toEqual([9, 8]);
    expect(BLOCKS_PER_LOOKUP).toBe(5);
    expect(changeHeights({ heightBefore: 95, height: 100 })).toEqual([100, 99, 98, 97, 96]);
    expect(changeHeights({ heightBefore: 94, height: 100 })).toEqual([]);
    expect(changeHeights({ heightBefore: 9, height: 9 })).toEqual([]);
  });
});

describe("lookupIncoming", () => {
  const change = { heightBefore: 7, height: 9 };
  const paid = [block(8, [tx("0x08", other, [[me, "5"]])]), block(9, [])];

  it("finds the transfers once the change's blocks are read", () => {
    expect(lookupIncoming(change, held(...paid), 12, new Set(), me, new Set())).toEqual([
      { txHash: "0x08", sender: other, amount: "5", height: 8, position: 0 },
    ]);
    expect(lookupIncoming(change, held(paid[1] as BlockInfo), 12, new Set(), me, new Set())).toBe("reading");
  });

  it("ends without a sender where none can be named", () => {
    // Over more blocks than the lookup reads: a sender in some of them may have paid only part.
    expect(lookupIncoming({ heightBefore: 1, height: 9 }, held(...paid), 12, new Set(), me, new Set())).toBe("too wide");
    // An account read a block or two ahead of the polled tip: still to read.
    expect(lookupIncoming(change, held(...paid), 8, new Set(), me, new Set())).toBe("reading");
    // The tip far below the change, or a read found no block, as after a devnet restart.
    expect(lookupIncoming(change, held(...paid), 6, new Set(), me, new Set())).toBe("unavailable");
    expect(lookupIncoming(change, held(paid[1] as BlockInfo), 12, new Set([8]), me, new Set())).toBe("unavailable");
    // Mid-repair of a reorganization: block 9 names another parent than the held 8.
    expect(lookupIncoming(change, held(paid[0] as BlockInfo, block(9, [], "0", "1")), 12, new Set(), me, new Set())).toBe(
      "reading",
    );
    // The change came with another block 9 than the one held now: a reorganization replaced it.
    const withHash = { ...change, blockHash: hashOf(9, "7") };
    expect(lookupIncoming(withHash, held(...paid), 12, new Set(), me, new Set())).toBe("replaced");
    expect(lookupIncoming({ ...change, blockHash: hashOf(9) }, held(...paid), 12, new Set(), me, new Set())).toEqual([
      { txHash: "0x08", sender: other, amount: "5", height: 8, position: 0 },
    ]);
    // The node does not hold the bodies.
    const bare = { ...(paid[0] as BlockInfo), transactions: undefined };
    expect(lookupIncoming(change, held(bare, paid[1] as BlockInfo), 12, new Set(), me, new Set())).toBe("no bodies");
  });
});

describe("replacesHeld", () => {
  it("is true when a read brings another block at a height already held", () => {
    const blocks = held(block(3), block(4));
    expect(replacesHeld(blocks, held(block(4, [], "1")))).toBe(true);
    expect(replacesHeld(blocks, held(block(4), block(5)))).toBe(false);
    expect(replacesHeld(new Map(), held(block(4)))).toBe(false);
  });
});

describe("inWindow", () => {
  it("covers the size heights ending at the tip, none below 0 or above the tip", () => {
    expect([79, 80, 99, 100, 101].map((height) => inWindow(height, 99, 20))).toEqual([false, true, true, false, false]);
    expect([-1, 0, 3].map((height) => inWindow(height, 3, 20))).toEqual([false, true, true]);
  });
});
