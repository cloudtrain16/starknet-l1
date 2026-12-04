// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { ActiveAccount } from "@/lib/accounts";
import { type AccountState, NodeApi } from "@/lib/nodeApi";
import type { SentTransaction } from "@/lib/sentLog";
import type { SignedTransfer, TransferPreview } from "@/lib/signer/protocol";
import type { SignerClient } from "@/lib/signer/signerClient";

import { SendSheet } from "./SendSheet";

afterEach(cleanup);

const scheme = "SLH-BLAKE2s-128s";
const me: ActiveAccount = {
  label: "My account 1",
  badge: "M1",
  address: "0x" + "aa".repeat(32),
  key: { kind: "seed", scheme, seed: "0x" + "09".repeat(48) },
};
const recipient = "0x" + "bb".repeat(32);
/** The account as the last poll read it: before its transfer at nonce 1 reached a block. */
const polled: AccountState = {
  address: me.address,
  exists: true,
  balance: "1000000000",
  nonce: 1,
  poolTx: undefined,
  tipHeight: 118,
  tipHash: undefined,
};

const preview: TransferPreview = {
  bodyBytes: 128,
  gas: 53_048,
  totalAmount: "1",
  maxFee: "106096",
  feeAtBasePrice: "106096",
  burnedAtBasePrice: "53048",
  tipAtBasePrice: "53048",
  balanceAfter: "999787807",
};
const signed: SignedTransfer = {
  hash: "0x" + "cd".repeat(32),
  raw: "0x00",
  bodyBytes: 128,
  transactionBytes: 7_984,
  signingMs: 260,
};

/**
 * A node at height 119, where `me` is at nonce 2, with `myPoolTx` in its pool; the addresses in
 * `newAccounts` have no record yet.
 */
function node(myPoolTx: string | null = null, newAccounts: ReadonlySet<string> = new Set()): typeof fetch {
  return (async (_url: string | URL | Request, init?: RequestInit) => {
    const calls = JSON.parse(String(init?.body)) as { id: number; method: string; params?: { address?: string } }[];
    const answers = calls.map((call) => ({
      jsonrpc: "2.0",
      id: call.id,
      result:
        call.method === "spq_submitTransaction"
          ? { hash: signed.hash, status: "pool" }
          : call.params?.address === me.address
            ? { tip: { hash: "0x" + "22".repeat(32), height: 119 }, exists: true, balance: "999893903", nonce: 2, pool_tx: myPoolTx }
            : newAccounts.has(String(call.params?.address))
              ? { tip: { hash: "0x" + "22".repeat(32), height: 119 }, exists: false, balance: "0", nonce: 0, pool_tx: null }
              : { tip: { hash: "0x" + "22".repeat(32), height: 119 }, exists: true, balance: "5", nonce: 0, pool_tx: null },
    }));
    return new Response(JSON.stringify(answers), { status: 200 });
  }) as typeof fetch;
}

function renderSheet(signer: Partial<SignerClient>, fetchImpl: typeof fetch, onSent = vi.fn()) {
  render(
    <SendSheet
      api={new NodeApi("https://node.test/v0", fetchImpl)}
      signer={signer as SignerClient}
      networkId={1}
      scheme={scheme}
      numFundedAccounts={512}
      me={me}
      myAccount={polled}
      nextBasePrice="1"
      blockedReason={undefined}
      onClose={() => {}}
      onSent={onSent}
    />,
  );
  return onSent;
}

function fillAndReview() {
  fireEvent.change(screen.getByLabelText("To"), { target: { value: recipient } });
  fireEvent.change(screen.getByLabelText("Amount"), { target: { value: "1" } });
  fireEvent.click(screen.getByRole("button", { name: "Review" }));
}

describe("SendSheet", () => {
  it("signs at the nonce and balance the node has now, not at the last poll's", async () => {
    const previewTransfer = vi.fn<SignerClient["previewTransfer"]>().mockResolvedValue(preview);
    const signTransfer = vi.fn<SignerClient["signTransfer"]>().mockResolvedValue(signed);
    const onSent = renderSheet({ previewTransfer, signTransfer }, node());

    fillAndReview();
    fireEvent.click(await screen.findByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(onSent).toHaveBeenCalledTimes(1));

    expect(previewTransfer.mock.calls[0]?.[4]).toBe("999893903");
    expect(signTransfer.mock.calls[0]?.[1]).toEqual({
      nonce: 2,
      price: "2",
      priority: "1",
      transfers: [{ recipient, amount: "1" }],
    });
    expect((onSent.mock.calls[0]?.[0] as SentTransaction).nonce).toBe(2);
  });

  it("does not sign while the account has a transaction in the pool", async () => {
    const signer: Partial<SignerClient> = {
      previewTransfer: vi.fn<SignerClient["previewTransfer"]>().mockResolvedValue(preview),
      signTransfer: vi.fn<SignerClient["signTransfer"]>().mockResolvedValue(signed),
    };
    renderSheet(signer, node("0x" + "ee".repeat(32)));

    fillAndReview();
    await screen.findByText(
      "This account has a transaction in the pool. The pool holds one per account: send once it is in a block.",
    );
    expect(signer.previewTransfer).not.toHaveBeenCalled();
  });

  it("sends to several recipients in one transaction, counting a new account once", async () => {
    const account500 = "0x" + "0f94".repeat(16);
    const fresh = "0x" + "ee".repeat(32);
    const loadKey = vi.fn<SignerClient["loadKey"]>().mockResolvedValue({
      address: account500,
      publicKey: "0x00",
      scheme,
      loadMs: 0,
    });
    const previewTransfer = vi.fn<SignerClient["previewTransfer"]>().mockResolvedValue(preview);
    const signTransfer = vi.fn<SignerClient["signTransfer"]>().mockResolvedValue(signed);
    const onSent = renderSheet({ loadKey, previewTransfer, signTransfer }, node(null, new Set([fresh])));

    fireEvent.change(screen.getByLabelText("To"), { target: { value: "500" } });
    fireEvent.change(screen.getByLabelText("Amount"), { target: { value: "1,000" } });
    fireEvent.click(screen.getByRole("button", { name: "Add recipient" }));
    fireEvent.change(screen.getByLabelText("To, transfer 2"), { target: { value: fresh } });
    fireEvent.change(screen.getByLabelText("Amount, transfer 2"), { target: { value: "20" } });
    fireEvent.click(screen.getByRole("button", { name: "Add recipient" }));
    fireEvent.change(screen.getByLabelText("To, transfer 3"), { target: { value: fresh } });
    fireEvent.change(screen.getByLabelText("Amount, transfer 3"), { target: { value: "3" } });
    expect(screen.getByText(/3 transfers, 1,023 in all/)).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Review" }));

    await screen.findByText(/appears more than once\. The chain allows it/);
    expect(screen.getByText("1,023")).toBeDefined();
    // One new account though it is paid twice.
    expect(previewTransfer.mock.calls[0]?.[2]).toBe(1);
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(onSent).toHaveBeenCalledTimes(1));

    expect(signTransfer.mock.calls[0]?.[1].transfers).toEqual([
      { recipient: account500, amount: "1000" },
      { recipient: fresh, amount: "20" },
      { recipient: fresh, amount: "3" },
    ]);
    const entry = onSent.mock.calls[0]?.[0] as SentTransaction;
    expect(entry.transfers).toEqual([
      { to: account500, amount: "1000" },
      { to: fresh, amount: "20" },
      { to: fresh, amount: "3" },
    ]);
    expect(entry.amount).toBe("1023");
  });

  it("takes a pasted list as rows, and names the row that is wrong", async () => {
    const previewTransfer = vi.fn<SignerClient["previewTransfer"]>().mockResolvedValue(preview);
    renderSheet({ previewTransfer }, node());

    fireEvent.click(screen.getByRole("button", { name: "Paste a list" }));
    fireEvent.change(screen.getByLabelText("Transfers, one per line"), {
      target: { value: `${recipient}, 5\n${me.address}, 7` },
    });
    fireEvent.click(screen.getByRole("button", { name: "Use these" }));
    expect(screen.getByLabelText("To, transfer 2")).toHaveProperty("value", me.address);
    fireEvent.click(screen.getByRole("button", { name: "Review" }));
    await screen.findByText("Transfer 2: That is this account.");
    expect(previewTransfer).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Remove transfer 2" }));
    fireEvent.click(screen.getByRole("button", { name: "Paste a list" }));
    fireEvent.change(screen.getByLabelText("Transfers, one per line"), { target: { value: "500" } });
    fireEvent.click(screen.getByRole("button", { name: "Use these" }));
    expect(screen.getByText('Line 1 is not a recipient and an amount: "500".')).toBeDefined();
  });

  it("stops adding rows at the most a transaction holds", () => {
    renderSheet({}, node());
    const add = screen.getByRole("button", { name: "Add recipient" });
    for (let row = 1; row < 16; row++) fireEvent.click(add);
    expect(screen.getByLabelText("To, transfer 16")).toBeDefined();
    expect(add).toHaveProperty("disabled", true);
  });
});
