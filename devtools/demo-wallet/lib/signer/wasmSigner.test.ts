/**
 * The built signer (signer-pkg/, from `npm run build:signer`) loaded as the browser loads it,
 * in Node: the JavaScript surface the worker calls, end to end. The Rust tests cover the rules;
 * this covers the bindings.
 */
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { beforeAll, describe, expect, it } from "vitest";

const pkgDir = fileURLToPath(new URL("../../signer-pkg/", import.meta.url));
const wasmPath = `${pkgDir}demo_wallet_signer_bg.wasm`;

type Signer = typeof import("../../signer-pkg/demo_wallet_signer.js");
let signer: Signer;

beforeAll(async () => {
  if (!existsSync(wasmPath)) {
    throw new Error("signer-pkg/ is missing: run `npm run build:signer` first");
  }
  signer = await import("../../signer-pkg/demo_wallet_signer.js");
  await signer.default({ module_or_path: readFileSync(wasmPath) });
});

describe("the signer in WebAssembly", () => {
  it("derives dev-01's funded account 450 at the address the devnet gives it", () => {
    // The Rust test funded_seed_test checks the derivation against addresses the devnet's tests
    // also pin; this pins the address the browser build derives for dev-01 (network 1,
    // SLH-BLAKE2s-128s).
    const key = signer.WalletKey.funded(1n, 450, "SLH-BLAKE2s-128s");
    expect(key.address).toBe("0x9e9e145e840ca3d8bbade52673dad2a9d3c94d7fa82aa5f914acdc8fe35f29dc");
    expect(key.scheme).toBe("SLH-BLAKE2s-128s");
    expect(key.publicKey).toMatch(/^0x[0-9a-f]{64}$/);
    key.free();
  });

  it("signs a transfer that decodes back with a valid signature", () => {
    const key = signer.WalletKey.funded(1n, 450, "SLH-BLAKE2s-128s");
    const recipient = "0x" + "5a".repeat(32);
    const request = {
      nonce: 3,
      price: "2",
      priority: "1",
      transfers: [{ recipient, amount: "250000" }],
    };
    const signed = JSON.parse(key.signTransfer(JSON.stringify(request)));
    expect(signed.bodyBytes).toBe(128);
    expect(signed.transactionBytes).toBe(signed.raw.length / 2 - 1);
    const view = JSON.parse(signer.decodeTransaction(signed.raw));
    expect(view).toMatchObject({
      hash: signed.hash,
      sender: key.address,
      nonce: 3,
      price: "2",
      priority: "1",
      transfers: [{ recipient, amount: "250000" }],
      scheme: "SLH-BLAKE2s-128s",
      signatureBytes: 7856,
      signatureVerifies: true,
    });
    key.free();
  });

  it("signs a transaction to several recipients, one repeated, that decodes back in order", () => {
    const key = signer.WalletKey.funded(1n, 450, "SLH-BLAKE2s-128s");
    const first = "0x" + "5a".repeat(32);
    const second = "0x" + "6b".repeat(32);
    const transfers = [
      { recipient: first, amount: "1000" },
      { recipient: second, amount: "20" },
      { recipient: first, amount: "3" },
    ];
    const request = { nonce: 4, price: "2", priority: "1", transfers };
    const signed = JSON.parse(key.signTransfer(JSON.stringify(request)));
    // 128 bytes for one transfer, and 48 for each more: a 32-byte recipient and a 16-byte amount.
    expect(signed.bodyBytes).toBe(224);
    const view = JSON.parse(signer.decodeTransaction(signed.raw));
    expect(view).toMatchObject({ hash: signed.hash, sender: key.address, nonce: 4, transfers, signatureVerifies: true });
    // The gas of one transfer (53,048) with two more balance changes (500 each), 96 more body
    // bytes (16 each) and one new account (20,000), counted once though it is paid twice.
    const preview = JSON.parse(signer.previewTransfer(key.address, JSON.stringify(request), 1, "1", "1000000"));
    expect(preview.gas).toBe(53_048 + 2 * 500 + 96 * 16 + 20_000);
    expect(preview.totalAmount).toBe("1023");
    key.free();
  });

  it("prices a transfer with the node's gas", () => {
    const preview = JSON.parse(
      signer.previewTransfer(
        "0x" + "11".repeat(32),
        JSON.stringify({
          nonce: 0,
          price: "2",
          priority: "1",
          transfers: [{ recipient: "0x" + "22".repeat(32), amount: "1000" }],
        }),
        1,
        "1",
        "1000000",
      ),
    );
    // 50,000 + 2 x 500 + 128 x 16, and 20,000 for the recipient's new record.
    expect(preview.gas).toBe(73_048);
    expect(preview.maxFee).toBe("146096");
    expect(preview.balanceAfter).toBe("852904");
  });

  it("refuses a malformed request with the reason", () => {
    const key = signer.WalletKey.funded(1n, 450, "SLH-BLAKE2s-128s");
    expect(() =>
      key.signTransfer(
        JSON.stringify({ nonce: 0, price: "2", priority: "1", transfers: [{ recipient: "0x12", amount: "5" }] }),
      ),
    ).toThrow("recipient of transfer 0: the hex is 1 bytes long, not 32");
    expect(() => signer.WalletKey.funded(1n, 450, "RSA-2048")).toThrow("no signature scheme is named RSA-2048");
    key.free();
  });

  it("gives the block gas limit of ledger_core", () => {
    expect(signer.blockGasLimit()).toBe(30_000_000n);
  });

  it("makes the key of a seed the browser drew, as the native build does", () => {
    // The same seed and address as the signer's Rust test seed_key_test, so both builds agree.
    const key = signer.WalletKey.fromSeed("SLH-BLAKE2s-128s", "0x" + "09".repeat(48));
    expect(key.address).toBe("0x507c0a92ac9351f68aaa481d154fd15e62c8a7df7e32ef066e66d850f2ed9eda");
    key.free();
    expect(signer.seedLength("SLH-BLAKE2s-128s")).toBe(48);
    expect(signer.seedLength("SLH-DSA-SHA2-128s")).toBe(48);
    expect(() => signer.WalletKey.fromSeed("SLH-BLAKE2s-128s", "0x" + "09".repeat(47))).toThrow(
      "a SLH-BLAKE2s-128s seed is 48 bytes, and this one is 47",
    );
  });

  it("refuses to decode more hex than the largest transaction, and bytes that are not one", () => {
    expect(() => signer.decodeTransaction("0x" + "00".repeat(100_000))).toThrow(/^the hex is longer than \d+ bytes$/);
    expect(() => signer.decodeTransaction("0x00")).toThrow();
  });
});
