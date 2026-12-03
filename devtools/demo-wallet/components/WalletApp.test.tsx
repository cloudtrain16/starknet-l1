// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { WalletApp } from "./WalletApp";

const tipHash = "0x" + "22".repeat(32);
const watchedAddress = "0x" + "ab".repeat(32);
/** How many accounts the fake node says it funds. */
let fundedAccounts = 512;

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
 * A node at height 10 whose account reads fail while `accountsDown` is set, and which answers
 * the network read only once `networkGate` resolves.
 */
function fakeNode(networkGate: Promise<void> = Promise.resolve()) {
  const node = { accountsDown: true, accountReads: 0 };
  const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
    const calls = JSON.parse(String(init?.body)) as {
      id: number;
      method: string;
      params?: Record<string, unknown>;
    }[];
    if (calls.some((call) => call.method === "spq_getNetwork")) {
      await networkGate;
    }
    if (calls.some((call) => call.method === "spq_getAccount")) {
      node.accountReads += 1;
      if (node.accountsDown) throw new TypeError("Failed to fetch");
    }
    const answers = calls.map((call) => ({ jsonrpc: "2.0", id: call.id, result: answer(call.method, call.params) }));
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
      return { hash: tipHash, height: 10, timestamp: Math.floor(Date.now() / 1_000), next_base_price: "1" };
    case "spq_getAccount":
      return {
        tip: { hash: tipHash, height: 10 },
        address: params?.address,
        exists: true,
        balance: "250000",
        nonce: 0,
        pool_tx: null,
      };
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
    await screen.findByText(/block 10,/);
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
    await screen.findByText(/block 10,/);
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
    await screen.findByText(/block 10,/);

    const input = screen.getByLabelText("Account to watch");
    fireEvent.change(input, { target: { value: "503" } });
    fireEvent.click(screen.getByRole("button", { name: "Watch" }));
    await screen.findByText("Could not derive account 503: the signer did not load: the wasm did not load");
    expect(input).toHaveProperty("value", "503");
  });
});
