"use client";

import { useState } from "react";

import type { ActiveAccount } from "@/lib/accounts";
import { describeAmountInputError, formatAmount, parseAmountInput } from "@/lib/amounts";
import { type AccountState, type NodeApi, NodeApiError } from "@/lib/nodeApi";
import { parseRecipient, shortAddress } from "@/lib/recipient";
import { type SentTransaction, describeSent } from "@/lib/sentLog";
import type { TransferPreview, TransferRequest } from "@/lib/signer/protocol";
import type { SignerClient } from "@/lib/signer/signerClient";
import { MAX_TRANSFERS, type TransferDraft, parseTransferLines, repeatedRecipients, totalOf } from "@/lib/transfers";

import { CopyChip } from "./Copy";
import { Icon } from "./Icons";

interface SendSheetProps {
  api: NodeApi;
  signer: SignerClient;
  networkId: number;
  scheme: string;
  numFundedAccounts: number;
  /** The sending account. */
  me: ActiveAccount;
  /** The sending account as last read. */
  myAccount: AccountState;
  nextBasePrice: string;
  /** Why the account cannot send now; `undefined` when it can. */
  blockedReason: string | undefined;
  onClose: () => void;
  onSent: (sent: SentTransaction) => void;
}

/** One transfer as reviewed: its recipient resolved to an address. */
interface ReviewedTransfer {
  recipient: string;
  /** How the person named it: "Account 500", or the short address. */
  label: string;
  amount: string;
}

interface Review {
  transfers: ReviewedTransfer[];
  total: string;
  /** How many of the distinct recipients have no account record yet: each costs gas to create. */
  createdRecords: number;
  /** The labels of recipients named more than once. */
  repeated: string[];
  request: TransferRequest;
  preview: TransferPreview;
}

type Step =
  | { kind: "form"; error: string | undefined; busy: boolean }
  | { kind: "review"; review: Review }
  | { kind: "signing"; review: Review }
  | { kind: "done"; sent: SentTransaction };

const EMPTY_ROW: TransferDraft = { to: "", amount: "" };

/** The send flow of wallet mode: who and how much, one row per transfer, then a review, then sign. */
export function SendSheet(props: SendSheetProps) {
  const [rows, setRows] = useState<TransferDraft[]>([EMPTY_ROW]);
  const [pasting, setPasting] = useState(false);
  const [pasted, setPasted] = useState("");
  const [step, setStep] = useState<Step>({ kind: "form", error: undefined, busy: false });

  const setRow = (index: number, row: Partial<TransferDraft>) =>
    setRows((previous) => previous.map((each, at) => (at === index ? { ...each, ...row } : each)));
  const typedTotal = rows.reduce((sum, row) => {
    const parsed = parseAmountInput(row.amount);
    return "amount" in parsed ? sum + BigInt(parsed.amount) : sum;
  }, 0n);

  function usePasted() {
    const parsed = parseTransferLines(pasted);
    if ("error" in parsed) {
      setStep({ kind: "form", error: parsed.error, busy: false });
      return;
    }
    setRows(parsed.rows);
    setPasting(false);
    setStep({ kind: "form", error: undefined, busy: false });
  }

  async function review() {
    const fail = (error: string) => setStep({ kind: "form", error, busy: false });
    // Each row on its own first, so the message names the row.
    const checked: { input: ReturnType<typeof parseRecipient>; amount: string }[] = [];
    for (const [index, row] of rows.entries()) {
      const prefix = rows.length > 1 ? `Transfer ${index + 1}: ` : "";
      const amount = parseAmountInput(row.amount);
      if ("error" in amount) return fail(prefix + describeAmountInputError(amount.error));
      const input = parseRecipient(row.to, props.numFundedAccounts);
      if (input.kind === "invalid") return fail(prefix + input.reason);
      checked.push({ input, amount: amount.amount });
    }
    setStep({ kind: "form", error: undefined, busy: true });
    try {
      const transfers: ReviewedTransfer[] = [];
      for (const [index, { input, amount }] of checked.entries()) {
        let recipient: string;
        let label: string;
        if (input.kind === "index") {
          const key = await props.signer.loadKey({
            kind: "funded",
            network: props.networkId,
            scheme: props.scheme,
            index: input.index,
          });
          recipient = key.address;
          label = `Account ${input.index}`;
        } else if (input.kind === "address") {
          recipient = input.address;
          label = shortAddress(recipient);
        } else {
          // Checked above, row by row.
          throw new Error(input.reason);
        }
        if (recipient === props.me.address) {
          return fail(`${rows.length > 1 ? `Transfer ${index + 1}: ` : ""}That is this account.`);
        }
        transfers.push({ recipient, label, amount });
      }
      const distinct = [...new Set(transfers.map((transfer) => transfer.recipient))];
      // The sender read now, not at the last poll: a transfer that landed since would leave the
      // polled nonce behind, and the same transfer signed at it again is the one already sent.
      const accounts = await props.api.accounts([props.me.address, ...distinct]);
      const read = (address: string): AccountState => {
        const state = accounts.get(address);
        if (state === undefined) throw new NodeApiError(-32603, "the node answered no result", undefined);
        if (state instanceof NodeApiError) throw state;
        return state;
      };
      const mine = read(props.me.address);
      if (mine.poolTx !== undefined) {
        return fail(
          "This account has a transaction in the pool. The pool holds one per account: send once it is in a block.",
        );
      }
      // Gas creates a record once per distinct recipient without one, however often it is paid.
      const createdRecords = distinct.filter((address) => !read(address).exists).length;
      const request: TransferRequest = {
        nonce: mine.nonce,
        price: (BigInt(props.nextBasePrice) * 2n || 1n).toString(),
        priority: "1",
        transfers: transfers.map((transfer) => ({ recipient: transfer.recipient, amount: transfer.amount })),
      };
      const preview = await props.signer.previewTransfer(
        props.me.address,
        request,
        createdRecords,
        props.nextBasePrice,
        mine.balance,
      );
      const labelOf = new Map(transfers.map((transfer) => [transfer.recipient, transfer.label]));
      setStep({
        kind: "review",
        review: {
          transfers,
          total: totalOf(transfers.map((transfer) => transfer.amount)).toString(),
          createdRecords,
          repeated: repeatedRecipients(transfers.map((transfer) => transfer.recipient)).map(
            (recipient) => labelOf.get(recipient) ?? shortAddress(recipient),
          ),
          request,
          preview,
        },
      });
    } catch (error) {
      fail(errorText(error));
    }
  }

  async function confirm(review: Review) {
    setStep({ kind: "signing", review });
    try {
      const signed = await props.signer.signTransfer(props.me.key, review.request);
      // A lost answer comes back as unconfirmed; a request no node saw throws, and the form
      // shows why.
      // Stamped before the request: a block can land, and the poll see it, while it is under way.
      const sentAt = Date.now();
      const answer = await props.api.submitSigned(signed.raw, signed.hash);
      const sent: SentTransaction = {
        kind: "transfer",
        hash: signed.hash,
        fromLabel: props.me.label,
        from: props.me.address,
        nonce: review.request.nonce,
        transfers: review.transfers.map((transfer) => ({ to: transfer.recipient, amount: transfer.amount })),
        amount: review.total,
        gas: review.preview.gas,
        maxFee: review.preview.maxFee,
        sentAt,
        signingMs: Math.round(signed.signingMs),
        answer,
        status: undefined,
      };
      props.onSent(sent);
      setStep({ kind: "done", sent });
    } catch (error) {
      setStep({ kind: "form", error: errorText(error), busy: false });
    }
  }

  return (
    <div className="overlay" role="dialog" aria-modal="true" aria-labelledby="send-title">
      <div className="sheet">
        {step.kind === "form" && (
          <>
            <h2 id="send-title">Send</h2>
            <div className="step">Step 1 of 2</div>
            {props.blockedReason !== undefined && <p className="note">{props.blockedReason}</p>}
            {pasting ? (
              <div className="field">
                <label htmlFor="send-paste">Transfers, one per line</label>
                <textarea
                  id="send-paste"
                  className="paste"
                  rows={6}
                  value={pasted}
                  onChange={(event) => setPasted(event.target.value)}
                  placeholder={"500, 1000\n0x0f94…92d3, 250000"}
                  spellCheck={false}
                />
                <span className="hint">
                  A funded index or an address, then an amount in base units. Up to {MAX_TRANSFERS} lines.
                </span>
              </div>
            ) : (
              rows.map((row, index) => (
                <div key={index} className="transfer-row">
                  <div className="field">
                    {index === 0 && <label htmlFor="send-to-0">To</label>}
                    <input
                      id={`send-to-${index}`}
                      aria-label={index === 0 ? undefined : `To, transfer ${index + 1}`}
                      value={row.to}
                      onChange={(event) => setRow(index, { to: event.target.value })}
                      placeholder="500, or 0x and 64 hex digits"
                      autoComplete="off"
                      spellCheck={false}
                    />
                  </div>
                  <div className="field">
                    {index === 0 && <label htmlFor="send-amount-0">Amount</label>}
                    <input
                      id={`send-amount-${index}`}
                      aria-label={index === 0 ? undefined : `Amount, transfer ${index + 1}`}
                      value={row.amount}
                      onChange={(event) => setRow(index, { amount: event.target.value })}
                      placeholder="250,000"
                      inputMode="numeric"
                      autoComplete="off"
                    />
                  </div>
                  {rows.length > 1 && (
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={`Remove transfer ${index + 1}`}
                      onClick={() => setRows((previous) => previous.filter((_, at) => at !== index))}
                    >
                      <Icon name="x" size={14} />
                    </button>
                  )}
                </div>
              ))
            )}
            <div className="transfer-tools">
              {pasting ? (
                <>
                  <button type="button" className="btn" onClick={usePasted}>
                    Use these
                  </button>
                  <button type="button" className="btn link" onClick={() => setPasting(false)}>
                    Back to the rows
                  </button>
                </>
              ) : (
                <>
                  <button
                    type="button"
                    className="btn"
                    disabled={rows.length >= MAX_TRANSFERS}
                    onClick={() => setRows((previous) => [...previous, EMPTY_ROW])}
                  >
                    <Icon name="plus" size={14} />
                    Add recipient
                  </button>
                  <button
                    type="button"
                    className="btn link"
                    onClick={() => {
                      setPasted(rows.filter((row) => row.to !== "" || row.amount !== "").map((row) => `${row.to}, ${row.amount}`).join("\n"));
                      setPasting(true);
                    }}
                  >
                    Paste a list
                  </button>
                </>
              )}
            </div>
            <span className="hint small">
              {rows.length > 1 ? `${rows.length} transfers, ${formatAmount(typedTotal)} in all. ` : ""}
              In base units. Available: {formatAmount(props.myAccount.balance)}. One transaction holds up to{" "}
              {MAX_TRANSFERS} transfers.
            </span>
            {step.error !== undefined && <p className="error">{step.error}</p>}
            <div className="sheet-actions">
              <button className="btn" onClick={props.onClose}>
                Cancel
              </button>
              <button
                className="btn primary big"
                onClick={review}
                disabled={step.busy || pasting || props.blockedReason !== undefined}
              >
                {step.busy ? "Checking…" : "Review"}
              </button>
            </div>
          </>
        )}

        {(step.kind === "review" || step.kind === "signing") && (
          <ReviewStep
            review={step.review}
            nextBasePrice={props.nextBasePrice}
            signing={step.kind === "signing"}
            scheme={props.scheme}
            onBack={() => setStep({ kind: "form", error: undefined, busy: false })}
            onConfirm={() => confirm(step.review)}
          />
        )}

        {step.kind === "done" && (
          <>
            <h2 id="send-title">{step.sent.answer.kind === "refused" ? "Not sent" : "Sent"}</h2>
            <div className="step">
              Signed in {(step.sent.signingMs / 1000).toFixed(2)} s with {props.scheme}
            </div>
            {step.sent.answer.kind === "accepted" && (
              <p>
                {describeSent(step.sent)}.
                {step.sent.answer.where !== "included" && " Activity shows it until a block includes it."}
              </p>
            )}
            {step.sent.answer.kind === "unconfirmed" && (
              <p className="note">
                The node&apos;s answer was lost ({step.sent.answer.reason}), so the node may or may not hold it. The
                wallet asks for its status, and Activity shows whether it lands.
              </p>
            )}
            {step.sent.answer.kind === "refused" && (
              <p className="error">The node refused it: {step.sent.answer.reason}</p>
            )}
            <p className="small mono">{step.sent.hash}</p>
            <div className="sheet-actions">
              <button className="btn primary big" onClick={props.onClose}>
                Done
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function ReviewStep(props: {
  review: Review;
  nextBasePrice: string;
  signing: boolean;
  scheme: string;
  onBack: () => void;
  onConfirm: () => void;
}) {
  const { review } = props;
  const preview = review.preview;
  const covered = preview.balanceAfter !== null;
  const many = review.transfers.length > 1;
  return (
    <>
      <h2 id="send-title">Review</h2>
      <div className="step">Step 2 of 2</div>
      <div className="big-amount">{formatAmount(review.total)}</div>
      {many ? (
        <ul className="review-transfers">
          {review.transfers.map((transfer, index) => (
            <li key={`${transfer.recipient}-${index}`}>
              <span>{transfer.label}</span>
              <CopyChip value={transfer.recipient} what={`recipient ${index + 1} address`} />
              <span className="spacer" />
              <span className="num">{formatAmount(transfer.amount)}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p>
          To {review.transfers[0]?.label}{" "}
          <span className="mono small">{shortAddress(review.transfers[0]?.recipient ?? "")}</span>
        </p>
      )}
      {review.repeated.length > 0 && (
        <p className="note">
          {review.repeated.join(", ")} {review.repeated.length === 1 ? "appears" : "appear"} more than once. The chain
          allows it: each transfer is paid on its own.
        </p>
      )}
      <p className="note">
        {many ? "These transfers send" : "This transfer sends"} in the next block, in one transaction: this account
        has no delay. The devnet has no delayed transfers yet.
      </p>
      <dl className="facts">
        <dt>Fee, at most</dt>
        <dd>{formatAmount(preview.maxFee)}</dd>
        {preview.burnedAtBasePrice !== null && preview.tipAtBasePrice !== null && (
          <>
            <dt className="small">At base price {props.nextBasePrice}</dt>
            <dd className="small">
              {formatAmount(preview.burnedAtBasePrice)} burned, {formatAmount(preview.tipAtBasePrice)} to the producer
            </dd>
          </>
        )}
        <dt className="small">Gas</dt>
        <dd className="small">
          {formatAmount(String(preview.gas))}
          {review.createdRecords === 1
            ? ", 20,000 of it for a new account"
            : review.createdRecords > 1
              ? `, ${formatAmount(String(review.createdRecords * 20_000))} of it for ${review.createdRecords} new accounts`
              : ""}
        </dd>
        <dt>Balance after</dt>
        <dd>{covered ? formatAmount(preview.balanceAfter ?? "0") : "Not enough"}</dd>
      </dl>
      {!covered && (
        <p className="error">
          The balance does not cover {formatAmount(preview.totalAmount)} plus a fee of up to{" "}
          {formatAmount(preview.maxFee)}.
        </p>
      )}
      <div className="sheet-actions">
        <button className="btn" onClick={props.onBack} disabled={props.signing}>
          Back
        </button>
        <button className="btn primary big" onClick={props.onConfirm} disabled={props.signing || !covered}>
          {props.signing ? `Signing with ${props.scheme}…` : "Confirm"}
        </button>
      </div>
    </>
  );
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
