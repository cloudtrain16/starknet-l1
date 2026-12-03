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

/** A node at height 119, where `me` is at nonce 2, with `myPoolTx` in its pool. */
function node(myPoolTx: string | null = null): typeof fetch {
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
});
