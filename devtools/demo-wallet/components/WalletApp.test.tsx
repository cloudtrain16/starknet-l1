// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { WalletApp } from "./WalletApp";

const tipHash = "0x" + "22".repeat(32);
const watchedAddress = "0x" + "ab".repeat(32);
/** How many accounts the fake node says it funds. */
let fundedAccounts = 512;
/** Whether the fake node answers spq_getBlock with its blocks, a minute apart. */
let servesBlocks = false;
/** Whether the fake node's block reads fail, while every other read answers. */
let blocksDown = false;
/** Whether the fake node answers each block read in a batch with an error, the batch itself answering. */
let blockItemsFail = false;
/** How long the fake node takes to answer a block read, in milliseconds. */
let blockReadMs = 0;
/** The fake chain's tip height; its tip block holds the one transaction, paying `watchedAddress`. */
let chainTip = 10;
const sender = "0x" + "cc".repeat(32);

function blockHash(height: number): string {
  return height === chainTip ? tipHash : "0x" + height.toString(16).padStart(64, "0");
}

function fakeBlock(height: number): unknown {
  const transactions =
    height === chainTip
      ? [
          {
            hash: "0x" + "77".repeat(32),
            sender,
            nonce: 4,
            price: "2",
            priority: "1",
            transfers: [{ recipient: watchedAddress, amount: "2500000" }],
            definition: null,
          },
        ]
      : [];
  return {
    hash: blockHash(height),
    height,
    // Genesis has no parent; its field holds a hash all the same.
    parent_hash: height === 0 ? "0x" + "ff".repeat(32) : blockHash(height - 1),
    timestamp: Math.floor(Date.now() / 1_000) - (chainTip - height) * 60,
    gas: 53_048 * transactions.length,
    base_price: "1",
    reward_address: "0x" + "00".repeat(31) + "01",
    tx_list_commitment: "0x" + "00".repeat(32),
    tx_hashes: transactions.map((tx) => tx.hash),
    transactions,
  };
}

/** A signer worker that never answers: this flow watches an address and signs nothing. */
class SilentWorker {
  onmessage: unknown = null;
  onerror: unknown = null;
  onmessageerror: unknown = null;
  postMessage(): void {}
  terminate(): void {}
}

/** A signer worker that fails as soon as the page asks it anything. */
class BrokenWorker extends SilentWorker {
  override postMessage(): void {
    (this.onerror as (event: { message: string; preventDefault: () => void }) => void)({
      message: "the wasm did not load",
      preventDefault: () => {},
    });
  }
}

/**
 * A signer worker that cannot load a funded key, and makes keys from seeds: the wallet's
 * account fails to load, and a new one succeeds.
 */
class FundedKeysFailWorker extends SilentWorker {
  override postMessage(sent?: unknown): void {
    const message = sent as { id: number; op: string; key?: { kind: string } };
    const reply = (data: unknown): void => {
      setTimeout(() => (this.onmessage as (event: { data: unknown }) => void)({ data }), 0);
    };
    switch (message.op) {
      case "seedLength":
        return reply({ id: message.id, ok: true, value: 48 });
      case "loadKey":
        return message.key?.kind === "funded"
          ? reply({ id: message.id, ok: false, error: "no funded keys here" })
          : reply({ id: message.id, ok: true, value: { address: "0x" + "aa".repeat(32), publicKey: "0x00", scheme: "SLH-BLAKE2s-128s", loadMs: 0 } });
      default:
        return reply({ id: message.id, ok: false, error: `no ${message.op} here` });
    }
  }
}

/**
 * A node at height 10 whose account reads fail while `accountsDown` is set, and which answers
 * the network read only once `networkGate` resolves.
 */
function fakeNode(networkGate: Promise<void> = Promise.resolve()) {
  const node = { accountsDown: true, accountReads: 0, blockReadsInFlight: 0, mostBlockReadsInFlight: 0 };
  const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
    const calls = JSON.parse(String(init?.body)) as {
      id: number;
      method: string;
      params?: Record<string, unknown>;
    }[];
    if (calls.some((call) => call.method === "spq_getNetwork")) {
      await networkGate;
    }
    const readsBlocks = calls.some((call) => call.method === "spq_getBlock");
    if (blocksDown && readsBlocks) {
      throw new TypeError("Failed to fetch");
    }
    if (readsBlocks) {
      node.blockReadsInFlight += 1;
      node.mostBlockReadsInFlight = Math.max(node.mostBlockReadsInFlight, node.blockReadsInFlight);
      // Slow enough for a second read to be asked for while this one runs.
      await new Promise((resolve) => setTimeout(resolve, blockReadMs));
      node.blockReadsInFlight -= 1;
    }
    if (calls.some((call) => call.method === "spq_getAccount")) {
      node.accountReads += 1;
      if (node.accountsDown) throw new TypeError("Failed to fetch");
    }
    const answers = calls.map((call) =>
      blockItemsFail && call.method === "spq_getBlock"
        ? { jsonrpc: "2.0", id: call.id, error: { code: -32603, message: "NODE_STOPPED" } }
        : { jsonrpc: "2.0", id: call.id, result: answer(call.method, call.params) },
    );
    return new Response(JSON.stringify(answers), { status: 200 });
  }) as typeof fetch;
  return { node, fetchImpl };
}

function answer(method: string, params: Record<string, unknown> | undefined): unknown {
  switch (method) {
    case "spq_getNetwork":
      return {
        api_version: "0.1.0",
        network_id: 1,
        genesis_hash: "0x" + "11".repeat(32),
        scheme: "SLH-BLAKE2s-128s",
        tx_format: "transfer",
        block_interval_secs: 60,
        max_future_timestamp_secs: 60,
        funded_accounts: fundedAccounts,
        node_commit: null,
      };
    case "spq_getTip":
      return { hash: tipHash, height: chainTip, timestamp: Math.floor(Date.now() / 1_000), next_base_price: "1" };
    case "spq_getAccount":
      return {
        tip: { hash: tipHash, height: chainTip },
        address: params?.address,
        exists: true,
        balance: "250000",
        nonce: 0,
        pool_tx: null,
      };
    case "spq_getBlock":
      // Unless asked for, no blocks: the chain panel stays empty, which most flows do not look at.
      return servesBlocks && typeof params?.block_id === "number" && params.block_id <= chainTip ? fakeBlock(params.block_id) : null;
    default:
      throw new Error(`the fake node has no ${method}`);
  }
}

describe("WalletApp", () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.stubGlobal("Worker", SilentWorker);
    window.localStorage.clear();
    fundedAccounts = 512;
    servesBlocks = false;
    blocksDown = false;
    blockReadMs = 0;
    chainTip = 10;
    blockItemsFail = false;
  });
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it("shows a failed read of a new watch entry, and reads it again at the next poll", async () => {
    const { node, fetchImpl } = fakeNode();
    vi.stubGlobal("fetch", fetchImpl);
    render(<WalletApp />);
    // The first poll reads the network and the tip; nothing is watched, so no account.
    await screen.findByRole("button", { name: /Block 10/ });
    expect(node.accountReads).toBe(0);

    fireEvent.change(screen.getByLabelText("Account to watch"), { target: { value: watchedAddress } });
    fireEvent.click(screen.getByRole("button", { name: "Watch" }));
    await screen.findByText("Cannot read the node: Failed to fetch");
    expect(node.accountReads).toBe(1);

    // The tip has not moved, and the next poll reads the account all the same.
    node.accountsDown = false;
    await act(() => vi.advanceTimersByTimeAsync(5_000));
    await screen.findByText("250,000");
    expect(node.accountReads).toBe(2);
    expect(screen.queryByText("Cannot read the node: Failed to fetch")).toBeNull();
  });

  it("offers funded accounts only once the node says how many it funds", async () => {
    fundedAccounts = 256;
    let releaseNetwork = () => {};
    const { fetchImpl } = fakeNode(new Promise<void>((resolve) => (releaseNetwork = resolve)));
    vi.stubGlobal("fetch", fetchImpl);
    render(<WalletApp />);

    // Before the node answers, a range from the fallback of 512 would offer 500 to 510, which
    // this devnet does not fund.
    const picker = screen.getByLabelText("Or use an account funded at genesis") as HTMLSelectElement;
    expect(picker.disabled).toBe(true);
    expect([...picker.options].map((option) => option.value)).toEqual(["", "new"]);

    releaseNetwork();
    await screen.findByRole("button", { name: /Block 10/ });
    expect(picker.disabled).toBe(false);
    expect([...picker.options].map((option) => option.value)).toEqual([
      "",
      ...Array.from({ length: 11 }, (_, offset) => `funded:${244 + offset}`),
      "new",
    ]);
    expect(screen.getByLabelText("Account to watch")).toHaveProperty("placeholder", "255, or an address");
  });

  it("keeps the stored account once the network read lands", async () => {
    window.localStorage.setItem(
      `spq-demo-wallet:1:${"0x" + "11".repeat(32)}:choice`,
      JSON.stringify({ kind: "funded", index: 503 }),
    );
    vi.stubGlobal("fetch", fakeNode().fetchImpl);
    render(<WalletApp />);

    expect(await screen.findByLabelText("Switch account")).toHaveProperty("value", "funded:503");
  });

  it("says why a funded account could not be watched, and keeps what was typed", async () => {
    vi.stubGlobal("Worker", BrokenWorker);
    vi.stubGlobal("fetch", fakeNode().fetchImpl);
    render(<WalletApp />);
    await screen.findByRole("button", { name: /Block 10/ });

    const input = screen.getByLabelText("Account to watch");
    fireEvent.change(input, { target: { value: "503" } });
    fireEvent.click(screen.getByRole("button", { name: "Watch" }));
    await screen.findByText("Could not derive account 503: the signer did not load: the wasm did not load");
    expect(input).toHaveProperty("value", "503");
  });

  it("opens the chain panel from the status strip, at the tip block", async () => {
    servesBlocks = true;
    const { node, fetchImpl } = fakeNode();
    node.accountsDown = false;
    vi.stubGlobal("fetch", fetchImpl);
    render(<WalletApp />);

    const strip = await screen.findByRole("button", { name: /Block 10/ });
    expect(strip).toHaveProperty("ariaExpanded", "false");
    // The strip draws the window's pace once the blocks are read.
    await screen.findByText("60.0 s blocks");
    fireEvent.click(strip);
    expect(strip).toHaveProperty("ariaExpanded", "true");

    const chain = screen.getByRole("region", { name: "Chain" });
    expect(within(chain).getByRole("button", { name: "Block 10, 1 transaction", pressed: true })).toBeDefined();
    expect(within(chain).getByText("Transactions in block")).toBeDefined();
    // One transaction in the window: singular wherever it is counted.
    expect(within(chain).getByText("Busiest: block 10, 1 transaction")).toBeDefined();
    // The block's value moved, and the one transaction's amount.
    expect(within(chain).getAllByText("2,500,000")).toHaveLength(2);
    expect(within(chain).getByRole("button", { name: "Copy sender address" })).toBeDefined();
    // Block 9 is one click back.
    fireEvent.click(within(chain).getByRole("button", { name: "Previous block" }));
    expect(within(chain).getByText("No transactions: a block with only its reward.")).toBeDefined();
  });

  it("leaves the accounts made in this browser out of Watching", async () => {
    const genesis = "0x" + "11".repeat(32);
    const mine = "0x" + "aa".repeat(32);
    window.localStorage.setItem(
      `spq-demo-wallet:1:${genesis}:own-accounts`,
      JSON.stringify([{ label: "My account 1", scheme: "SLH-BLAKE2s-128s", seed: "0x" + "09".repeat(48), address: mine, createdAt: 1 }]),
    );
    window.localStorage.setItem(
      `spq-demo-wallet:1:${genesis}:watched`,
      JSON.stringify([
        { address: mine, index: undefined },
        { address: watchedAddress, index: undefined },
      ]),
    );
    const { node, fetchImpl } = fakeNode();
    node.accountsDown = false;
    vi.stubGlobal("fetch", fetchImpl);
    render(<WalletApp />);

    const watching = await screen.findByRole("region", { name: "Watching" });
    await within(watching).findByText("1 account");
    expect(within(watching).getAllByRole("button", { name: /^Stop watching/ })).toHaveLength(1);
    expect(within(watching).getByTitle(watchedAddress)).toBeDefined();
    expect(within(watching).queryByTitle(mine)).toBeNull();
  });

  it("shows a signer failure as the wallet's own, not as a node that does not answer", async () => {
    vi.stubGlobal("Worker", BrokenWorker);
    window.localStorage.setItem(
      `spq-demo-wallet:1:${"0x" + "11".repeat(32)}:choice`,
      JSON.stringify({ kind: "funded", index: 503 }),
    );
    const { node, fetchImpl } = fakeNode();
    node.accountsDown = false;
    vi.stubGlobal("fetch", fetchImpl);
    render(<WalletApp />);

    await screen.findByText("The signer failed: the signer did not load: the wasm did not load");
    expect(screen.getByRole("button", { name: /Block 10/ })).toBeDefined();
    expect(screen.queryByText("No answer from the node")).toBeNull();
  });

  it("says when blocks cannot be read, though the node answers everything else", async () => {
    blocksDown = true;
    const { node, fetchImpl } = fakeNode();
    node.accountsDown = false;
    vi.stubGlobal("fetch", fetchImpl);
    render(<WalletApp />);

    await screen.findByText("Cannot read blocks: Failed to fetch");
    expect(screen.getByRole("button", { name: /Block 10/ })).toBeDefined();
    blocksDown = false;
    servesBlocks = true;
    await act(() => vi.advanceTimersByTimeAsync(5_000));
    expect(screen.queryByText("Cannot read blocks: Failed to fetch")).toBeNull();
  });

  it("clears a signer failure once the signer works again", async () => {
    vi.stubGlobal("Worker", FundedKeysFailWorker);
    window.localStorage.setItem(
      `spq-demo-wallet:1:${"0x" + "11".repeat(32)}:choice`,
      JSON.stringify({ kind: "funded", index: 503 }),
    );
    const { node, fetchImpl } = fakeNode();
    node.accountsDown = false;
    vi.stubGlobal("fetch", fetchImpl);
    render(<WalletApp />);

    await screen.findByText("The signer failed: no funded keys here");
    fireEvent.change(screen.getByLabelText("Switch account"), { target: { value: "new" } });
    await screen.findByText("My account 1");
    expect(screen.queryByText("The signer failed: no funded keys here")).toBeNull();
  });

  it("reads blocks one batch at a time, and reads a block picked during a read right after it", async () => {
    servesBlocks = true;
    blockReadMs = 50;
    const { node, fetchImpl } = fakeNode();
    node.accountsDown = false;
    vi.stubGlobal("fetch", fetchImpl);
    render(<WalletApp />);

    const strip = await screen.findByRole("button", { name: /Block 10/ });
    fireEvent.click(strip);
    const chain = screen.getByRole("region", { name: "Chain" });
    await within(chain).findByText("Transactions in block");
    // Back to block 1 while reads run: each pick asks for a read, as the poll does.
    for (let step = 0; step < 9; step++) fireEvent.click(within(chain).getByRole("button", { name: "Previous block" }));
    await within(chain).findByRole("heading", { name: "Block 1" });
    await within(chain).findByText("No transactions: a block with only its reward.");
    expect(node.mostBlockReadsInFlight).toBe(1);
  });

  it("reads a block picked below the window at once, not at the next poll", async () => {
    servesBlocks = true;
    chainTip = 25;
    const { node, fetchImpl } = fakeNode();
    node.accountsDown = false;
    vi.stubGlobal("fetch", fetchImpl);
    render(<WalletApp />);

    fireEvent.click(await screen.findByRole("button", { name: /Block 25/ }));
    const chain = screen.getByRole("region", { name: "Chain" });
    await within(chain).findByText("Transactions in block");
    // The window is blocks 6 to 25; block 5 is read only when picked. Time is not advanced to the
    // next poll (5 s), so only the read the pick starts can bring it.
    for (let step = 0; step < 20; step++) fireEvent.click(within(chain).getByRole("button", { name: "Previous block" }));
    await within(chain).findByRole("heading", { name: "Block 5" });
    await within(chain).findByText("No transactions: a block with only its reward.");
  });

  it("says it is connecting, not that the node is down, before the first answer", async () => {
    let releaseNetwork = () => {};
    const { node, fetchImpl } = fakeNode(new Promise<void>((resolve) => (releaseNetwork = resolve)));
    node.accountsDown = false;
    vi.stubGlobal("fetch", fetchImpl);
    render(<WalletApp />);

    expect(screen.getByRole("button", { name: "Connecting to the node…" })).toBeDefined();
    expect(screen.queryByText("No answer from the node")).toBeNull();
    releaseNetwork();
    await screen.findByRole("button", { name: /Block 10/ });
  });

  it("shows a block read that failed for each block as an error, not as blocks the chain lost", async () => {
    blockItemsFail = true;
    const { node, fetchImpl } = fakeNode();
    node.accountsDown = false;
    vi.stubGlobal("fetch", fetchImpl);
    render(<WalletApp />);

    await screen.findByText("Cannot read block 10: NODE_STOPPED");
    expect(screen.getByRole("button", { name: /Block 10/ })).toBeDefined();
  });

  it("reads accounts without waiting for a slow block read", async () => {
    window.localStorage.setItem(
      `spq-demo-wallet:1:${"0x" + "11".repeat(32)}:watched`,
      JSON.stringify([{ address: watchedAddress, index: undefined }]),
    );
    servesBlocks = true;
    // Far longer than the wait below: only a poll that does not wait on it shows the balance.
    blockReadMs = 4_000;
    const { node, fetchImpl } = fakeNode();
    node.accountsDown = false;
    vi.stubGlobal("fetch", fetchImpl);
    render(<WalletApp />);

    await screen.findByText("250,000", {}, { timeout: 1_000 });
    expect(node.blockReadsInFlight).toBe(1);
  });
});
