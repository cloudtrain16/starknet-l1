// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { summarize } from "@/lib/chain";
import type { BlockInfo, Tip } from "@/lib/nodeApi";

import { ChainPanel } from "./ChainPanel";

afterEach(cleanup);

const tip: Tip = { hash: "0x" + "22".repeat(32), height: 10, timestamp: 1_000, nextBasePrice: "1" };

/** Block 10 of the branch the tip replaced: another hash at the tip's height. */
const oldTipBlock: BlockInfo = {
  hash: "0x" + "99".repeat(32),
  height: 10,
  parentHash: "0x" + "09".repeat(32),
  timestamp: 990,
  gas: 0,
  basePrice: "1",
  rewardAddress: "0x" + "00".repeat(31) + "01",
  txHashes: [],
  transactions: [],
};

describe("ChainPanel", () => {
  it("does not show a replaced block as the tip while the window is empty", () => {
    render(
      <ChainPanel
        tip={tip}
        now={1_000_000}
        summary={summarize([], undefined)}
        window={[]}
        held={new Map([[10, oldTipBlock]])}
        targetSecs={10}
        blockGasLimit={undefined}
        selectedHeight={undefined}
        onSelect={() => {}}
        me={undefined}
        myHashes={new Set()}
      />,
    );
    expect(screen.getByText("Reading block 10…")).toBeDefined();
    expect(screen.queryByTitle(oldTipBlock.hash)).toBeNull();
  });
});
