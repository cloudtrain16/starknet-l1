// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { ActivityItem } from "@/lib/activity";
import type { BalanceChange } from "@/lib/balanceHistory";
import type { SentTransaction } from "@/lib/sentLog";

import type { IncomingLookup } from "@/lib/chain";

import { ActivityList } from "./ActivityList";

afterEach(cleanup);

const me = "0x" + "aa".repeat(32);
const sender = "0x" + "cd6c".repeat(16);
const txHash = "0x" + "b8e2".repeat(16);
const now = 1_000_000_000;

const change: BalanceChange = {
  height: 92,
  heightBefore: 91,
  delta: "2500000",
  balance: "1002500000",
  nonceBefore: 1,
  nonceAfter: 1,
  seenAt: now - 5 * 60_000,
};

function sent({ to, ...overrides }: Partial<SentTransaction> & { to?: string }): SentTransaction {
  const amount = overrides.amount ?? "1";
  return {
    kind: "transfer",
    hash: "0x" + "3f0e".repeat(16),
    fromLabel: "My account 1",
    from: me,
    nonce: 1,
    transfers: [{ to: to ?? "0x" + "0f94".repeat(16), amount }],
    amount,
    gas: 53_048,
    maxFee: "106096",
    sentAt: now - 84_000,
    signingMs: 620,
    answer: { kind: "accepted", hash: "0x" + "3f0e".repeat(16), where: "pool" },
    status: undefined,
    ...overrides,
  };
}

function renderList(items: ActivityItem[], incoming: IncomingLookup, onOpenBlock = vi.fn()) {
  render(
    <ActivityList
      items={items}
      senderNonce={2}
      tipHeight={127}
      now={now}
      incoming={() => incoming}
      onOpenBlock={onOpenBlock}
    />,
  );
  return onOpenBlock;
}

describe("ActivityList", () => {
  it("names who sent a received transfer, with its hash, from the block's bodies", () => {
    const onOpenBlock = renderList(
      [{ kind: "received", at: change.seenAt, change, amount: "2500000", besideMyTransfer: false }],
      [{ txHash, sender, amount: "2500000", height: 92, position: 4 }],
    );
    const row = screen.getByRole("listitem");
    expect(within(row).getByText("Received from")).toBeDefined();
    expect(within(row).getByTitle(sender)).toBeDefined();
    expect(within(row).getByTitle(txHash)).toBeDefined();
    expect(within(row).getByText("block 92 · 5 min ago")).toBeDefined();
    expect(within(row).getByText("+2,500,000")).toBeDefined();
    expect(within(row).getByText("Included")).toBeDefined();

    fireEvent.click(within(row).getByRole("button", { name: "Show details" }));
    expect(within(row).getByText(txHash)).toBeDefined();
    fireEvent.click(within(row).getByRole("button", { name: "92 · position 4 · 36 deep" }));
    expect(onOpenBlock).toHaveBeenCalledWith(92);
  });

  it("names the transfer's own block in a change over a few blocks", () => {
    // Read across blocks 117 to 119; the transfer was in 118.
    const few = { ...change, height: 119, heightBefore: 116 };
    renderList(
      [{ kind: "received", at: few.seenAt, change: few, amount: "1", besideMyTransfer: false }],
      [{ txHash, sender, amount: "1", height: 118, position: 0 }],
    );
    expect(screen.getByText("block 118 · 5 min ago")).toBeDefined();
    expect(screen.getByText("Received from")).toBeDefined();
  });

  it("says why a received change names no sender", () => {
    const wide = { ...change, height: 124, heightBefore: 100 };
    const notes: [IncomingLookup, string][] = [
      [
        "too wide",
        "It came in one of blocks 101 to 124, while the wallet was not reading this account. The wallet names senders only for a change over at most 5 blocks.",
      ],
      ["unavailable", "The chain no longer has its block, as after a devnet restart, so who sent it is not shown."],
      ["replaced", "A reorganization replaced its block since the wallet saw it, so who sent it is not shown."],
      ["no bodies", "The node does not hold its block's transactions, so who sent it is not shown."],
      ["too old", "Older than the changes the wallet looks up, so who sent it is not shown."],
    ];
    for (const [lookup, note] of notes) {
      renderList([{ kind: "received", at: wide.seenAt, change: wide, amount: "1", besideMyTransfer: false }], lookup);
      const row = screen.getByRole("listitem");
      expect(within(row).getByText("Received")).toBeDefined();
      expect(within(row).getByText("blocks 101–124 · 5 min ago")).toBeDefined();
      fireEvent.click(within(row).getByRole("button", { name: "Show details" }));
      expect(within(row).getByText(note)).toBeDefined();
      cleanup();
    }
  });

  it("says it is still reading the block, and names no sender yet", () => {
    renderList([{ kind: "received", at: change.seenAt, change, amount: "2500000", besideMyTransfer: true }], "reading");
    const row = screen.getByRole("listitem");
    expect(within(row).getByText("Received")).toBeDefined();
    expect(within(row).queryByRole("button", { name: "Copy sender address" })).toBeNull();
    fireEvent.click(within(row).getByRole("button", { name: "Show details" }));
    expect(
      within(row).getByText(
        "Reading the block for who sent it… This balance change also holds a transfer of yours, so this is the amount received net of its fee.",
      ),
    ).toBeDefined();
  });

  it("shows a send whose nonce went to another transaction as Replaced, struck through", () => {
    const replaced = sent({ status: { kind: "unknown" } });
    renderList([{ kind: "sent", at: replaced.sentAt, entry: replaced }], []);
    const row = screen.getByRole("listitem");
    expect(within(row).getByText("Replaced")).toBeDefined();
    expect(within(row).getByText("−1").className).toBe("amount void");
    expect(within(row).getByText("not included · 84 s ago")).toBeDefined();
    fireEvent.click(within(row).getByRole("button", { name: "Show details" }));
    expect(
      within(row).getByText(
        "Nonce 1 went to another transaction, so this one can never be included. Nothing was charged for it.",
      ),
    ).toBeDefined();
  });

  it("filters by kind", () => {
    const included = sent({ status: { kind: "included", blockHash: "0xff", height: 119, position: 0, depth: 9 } });
    renderList(
      [
        { kind: "sent", at: included.sentAt, entry: included },
        { kind: "received", at: change.seenAt, change, amount: "2500000", besideMyTransfer: false },
      ],
      [],
    );
    expect(screen.getAllByRole("listitem")).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: "Received" }));
    expect(screen.getAllByRole("listitem")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Mints" }));
    expect(screen.getByText("Nothing of this kind yet.")).toBeDefined();
  });

  it("shows a transaction to several recipients as one row, with each transfer in its details", () => {
    const second = "0x" + "744d".repeat(16);
    const third = "0x" + "cd6c".repeat(16);
    const first = "0x" + "0f94".repeat(16);
    const multi = sent({
      transfers: [
        { to: first, amount: "100" },
        { to: second, amount: "20" },
        { to: third, amount: "3" },
        { to: first, amount: "4" },
      ],
      amount: "127",
      status: { kind: "included", blockHash: "0xff", height: 119, position: 0, depth: 9 },
    });
    renderList([{ kind: "sent", at: multi.sentAt, entry: multi }], []);
    const row = screen.getByRole("listitem");
    expect(within(row).getByText("Sent to 3 accounts")).toBeDefined();
    expect(within(row).getByTitle(first)).toBeDefined();
    expect(within(row).getByText("+2 more")).toBeDefined();
    expect(within(row).getByText("−127")).toBeDefined();
    fireEvent.click(within(row).getByRole("button", { name: "Show details" }));
    expect(within(row).getByText("Transfer 1 of 4 · 100")).toBeDefined();
    expect(within(row).getByText("Transfer 4 of 4 · 4")).toBeDefined();
    expect(within(row).getByRole("button", { name: "Copy recipient 3 address" })).toBeDefined();
  });

  it("shows no depth for a block above the tip, as after a devnet restart to a shorter chain", () => {
    const included = sent({ status: { kind: "included", blockHash: "0xff", height: 119, position: 2, depth: 1 } });
    render(
      <ActivityList
        items={[{ kind: "sent", at: included.sentAt, entry: included }]}
        senderNonce={2}
        tipHeight={40}
        now={now}
        incoming={() => []}
        onOpenBlock={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Show details" }));
    expect(screen.getByRole("button", { name: "119 · position 2" })).toBeDefined();
  });

  it("titles a mint that did not go through by what happened to it", () => {
    const refused = sent({
      kind: "mint",
      hash: "0x" + "01".repeat(32),
      answer: { kind: "refused", reason: "the pool is full (POOL_FULL)", code: "POOL_FULL" },
    });
    const dropped = sent({ kind: "mint", hash: "0x" + "02".repeat(32), status: { kind: "unknown" } });
    renderList(
      [
        { kind: "minted", at: refused.sentAt, entry: refused },
        { kind: "minted", at: dropped.sentAt - 1, entry: dropped },
      ],
      [],
    );
    expect(screen.getByText("Mint refused")).toBeDefined();
    expect(screen.getByText("Mint not included")).toBeDefined();
    expect(screen.queryByText("Minted from the faucet")).toBeNull();
  });
});
