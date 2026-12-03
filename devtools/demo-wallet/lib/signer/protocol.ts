/**
 * The messages between the page and the signer worker, which runs `ledger_core` compiled to
 * WebAssembly off the main thread: an SLH-BLAKE2s-128s signature takes about a quarter of a
 * second, too long to block the page.
 */

import type { KeyRef } from "../accounts";

/** What the wallet asks to send, in the signer crate's `TransferRequest` shape. */
export interface TransferRequest {
  nonce: number;
  price: string;
  priority: string;
  transfers: { recipient: string; amount: string }[];
}

/** A key the worker now holds. */
export interface KeyInfo {
  address: string;
  publicKey: string;
  scheme: string;
  /** How long deriving the key took, in milliseconds; 0 when the worker already held it. */
  loadMs: number;
}

/** A signed transfer, ready to submit (the signer crate's `SignedTransfer`). */
export interface SignedTransfer {
  hash: string;
  raw: string;
  bodyBytes: number;
  transactionBytes: number;
  /** How long the signature took, in milliseconds. */
  signingMs: number;
}

/** What a transfer costs (the signer crate's `TransferPreview`). */
export interface TransferPreview {
  bodyBytes: number;
  gas: number;
  totalAmount: string;
  maxFee: string;
  feeAtBasePrice: string | null;
  burnedAtBasePrice: string | null;
  tipAtBasePrice: string | null;
  balanceAfter: string | null;
}

/** A decoded transaction (the signer crate's `TransactionView`). */
export interface TransactionView {
  hash: string;
  sender: string;
  nonce: number;
  price: string;
  priority: string;
  transfers: { recipient: string; amount: string }[];
  definitionBytes: number | null;
  scheme: string;
  publicKey: string;
  signatureBytes: number;
  signatureVerifies: boolean;
  transactionBytes: number;
}

export type SignerRequest =
  | { id: number; op: "loadKey"; key: KeyRef }
  | { id: number; op: "signTransfer"; key: KeyRef; request: TransferRequest }
  | {
      id: number;
      op: "previewTransfer";
      sender: string;
      request: TransferRequest;
      numCreatedRecords: number;
      basePrice: string;
      balance: string;
    }
  | { id: number; op: "decodeTransaction"; raw: string }
  | { id: number; op: "seedLength"; scheme: string }
  | { id: number; op: "blockGasLimit" };

export type SignerResponse =
  | { id: number; ok: true; value: unknown }
  | { id: number; ok: false; error: string };
