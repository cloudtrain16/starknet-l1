"use client";

import { useState } from "react";

import type { ActiveAccount } from "@/lib/accounts";
import { describeAmountInputError, formatAmount, parseAmountInput } from "@/lib/amounts";
import type { AccountState, NodeApi } from "@/lib/nodeApi";
import { parseRecipient, shortAddress } from "@/lib/recipient";
import { type SentTransaction, describeSent } from "@/lib/sentLog";
import type { TransferPreview, TransferRequest } from "@/lib/signer/protocol";
import type { SignerClient } from "@/lib/signer/signerClient";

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

interface Review {
  recipient: string;
  recipientLabel: string;
  createsRecord: boolean;
  amount: string;
  request: TransferRequest;
  preview: TransferPreview;
}

type Step =
  | { kind: "form"; error: string | undefined; busy: boolean }
  | { kind: "review"; review: Review }
  | { kind: "signing"; review: Review }
  | { kind: "done"; sent: SentTransaction };

/** The send flow of wallet mode: who and how much, then a review in plain words, then sign. */
export function SendSheet(props: SendSheetProps) {
  const [to, setTo] = useState("");
  const [amountText, setAmountText] = useState("");
  const [step, setStep] = useState<Step>({ kind: "form", error: undefined, busy: false });

  async function review() {
    const amount = parseAmountInput(amountText);
    if ("error" in amount) {
      setStep({ kind: "form", error: describeAmountInputError(amount.error), busy: false });
      return;
    }
    const recipientInput = parseRecipient(to, props.numFundedAccounts);
    if (recipientInput.kind === "invalid") {
      setStep({ kind: "form", error: recipientInput.reason, busy: false });
      return;
    }
    setStep({ kind: "form", error: undefined, busy: true });
    try {
      let recipient: string;
      let recipientLabel: string;
      if (recipientInput.kind === "index") {
        const key = await props.signer.loadKey({
          kind: "funded",
          network: props.networkId,
          scheme: props.scheme,
          index: recipientInput.index,
        });
        recipient = key.address;
        recipientLabel = `Account ${recipientInput.index}`;
      } else {
        recipient = recipientInput.address;
        recipientLabel = shortAddress(recipient);
      }
      if (recipient === props.me.address) {
        setStep({ kind: "form", error: "That is this account.", busy: false });
        return;
      }
      // The sender read now, not at the last poll: a transfer that landed since would leave the
      // polled nonce behind, and the same transfer signed at it again is the one already sent.
      const [mine, recipientState] = await Promise.all([
        props.api.account(props.me.address),
        props.api.account(recipient),
      ]);
      if (mine.poolTx !== undefined) {
        setStep({
          kind: "form",
          error: "This account has a transaction in the pool. The pool holds one per account: send once it is in a block.",
          busy: false,
        });
        return;
      }
      const createsRecord = !recipientState.exists;
      const request: TransferRequest = {
        nonce: mine.nonce,
        price: (BigInt(props.nextBasePrice) * 2n || 1n).toString(),
        priority: "1",
        transfers: [{ recipient, amount: amount.amount }],
      };
      const preview = await props.signer.previewTransfer(
        props.me.address,
        request,
        createsRecord ? 1 : 0,
        props.nextBasePrice,
        mine.balance,
      );
      setStep({
        kind: "review",
        review: { recipient, recipientLabel, createsRecord, amount: amount.amount, request, preview },
      });
    } catch (error) {
      setStep({ kind: "form", error: errorText(error), busy: false });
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
        to: review.recipient,
        amount: review.amount,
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
            <div className="field">
              <label htmlFor="send-to">To</label>
              <input
                id="send-to"
                value={to}
                onChange={(event) => setTo(event.target.value)}
                placeholder="500, or 0x and 64 hex digits"
                autoComplete="off"
                spellCheck={false}
              />
              <span className="hint">A funded account by index, or any address.</span>
            </div>
            <div className="field">
              <label htmlFor="send-amount">Amount</label>
              <input
                id="send-amount"
                value={amountText}
                onChange={(event) => setAmountText(event.target.value)}
                placeholder="250,000"
                inputMode="numeric"
                autoComplete="off"
              />
              <span className="hint">In base units. Available: {formatAmount(props.myAccount.balance)}</span>
            </div>
            {step.error !== undefined && <p className="error">{step.error}</p>}
            <div className="sheet-actions">
              <button className="btn" onClick={props.onClose}>
                Cancel
              </button>
              <button
                className="btn primary big"
                onClick={review}
                disabled={step.busy || props.blockedReason !== undefined}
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
  return (
    <>
      <h2 id="send-title">Review</h2>
      <div className="step">Step 2 of 2</div>
      <div className="big-amount">{formatAmount(review.amount)}</div>
      <p>
        To {review.recipientLabel} <span className="mono small">{shortAddress(review.recipient)}</span>
      </p>
      <p className="note">
        This transfer sends in the next block: this account has no delay. The devnet has no delayed
        transfers yet.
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
          {review.createsRecord ? ", 20,000 of it for the recipient's new account" : ""}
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
