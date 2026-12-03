import { describe, expect, it } from "vitest";

import { waitForNewTip } from "./waitForTip";

/** A clock that only moves when the wait sleeps, and a tip that changes after `changeAfterReads`. */
function fakeChain(changeAfterReads: number) {
  let reads = 0;
  let clock = 0;
  return {
    readTip: async () => {
      reads++;
      return { hash: reads > changeAfterReads ? "0xnew" : "0xold" };
    },
    sleep: async (ms: number) => {
      clock += ms;
    },
    now: () => clock,
    reads: () => reads,
  };
}

describe("waitForNewTip", () => {
  it("returns as soon as the tip moves", async () => {
    const chain = fakeChain(3);
    await waitForNewTip(chain.readTip, "0xold", 60_000, 2_000, chain.sleep, chain.now);
    expect(chain.reads()).toBe(4);
    expect(chain.now()).toBe(6_000);
  });

  it("returns at once when the tip already moved", async () => {
    const chain = fakeChain(0);
    await waitForNewTip(chain.readTip, "0xold", 60_000, 2_000, chain.sleep, chain.now);
    expect(chain.reads()).toBe(1);
  });

  it("fails at the deadline when no block comes", async () => {
    const chain = fakeChain(Number.POSITIVE_INFINITY);
    await expect(waitForNewTip(chain.readTip, "0xold", 10_000, 2_000, chain.sleep, chain.now)).rejects.toThrow(
      "no new block within 10 s",
    );
    expect(chain.now()).toBe(10_000);
  });
});
