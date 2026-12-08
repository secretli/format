/**
 * Short-code transfer of a share link in three legs through the relay: the
 * sender's CPace share and ML-KEM-768 encapsulation key (the offer), the
 * receiver's share and ML-KEM ciphertext with a tag proving it derived the
 * same key (the answer), and only then the link, sealed for the receiver
 * (the delivery). The relay sees public values, a tag and the sealed link,
 * which has one size whatever the link's; the words never leave the two
 * devices. FORMAT.md section 11.
 *
 * The keys come from both exchanges: CPace proves the words, and ML-KEM
 * keeps a recorded transfer closed should discrete logarithms on
 * ristretto255 ever become feasible. This is version 2 of the transfer;
 * version 1 was CPace alone, and the two do not interoperate.
 */
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { equalBytes } from "@noble/ciphers/utils.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import {
  CPaceError,
  calculateGenerator,
  cpaceIsk,
  cpaceShare,
  sampleScalar,
  scalarMultVfy,
} from "./cpace.js";
import { transferPassword } from "./transferWords.js";

/** Why a side ends a transfer early; delivering ends it as done. */
export type TransferCloseReason = "cancelled" | "mismatch";

/** The receiver's CPace share, its ML-KEM ciphertext and its proof of the same key. */
export interface TransferAnswer {
  readonly share: Uint8Array;
  readonly ciphertext: Uint8Array;
  readonly confirmation: Uint8Array;
}

/** The relay as the sender uses it, once the transfer holds its offer. */
export interface SenderRelay {
  /** Resolves with the receiver's answer once it exists. */
  awaitAnswer(): Promise<TransferAnswer>;
  /** Stores the sealed link, which ends the transfer as done. */
  deliver(sealed: Uint8Array): Promise<void>;
  close(reason: TransferCloseReason): Promise<void>;
}

/** The relay as the receiver uses it, after claiming the transfer. */
export interface ReceiverRelay {
  answer(answer: TransferAnswer): Promise<void>;
  /** Resolves with the sealed link once the sender delivered it. */
  awaitDelivery(): Promise<Uint8Array>;
  close(reason: TransferCloseReason): Promise<void>;
}

/** What both sides must agree on; only the words are secret. */
export interface TransferParty {
  readonly words: readonly [string, string];
  /** The transfer id, which the sender picks; also the CPace session id. */
  readonly sid: Uint8Array;
  readonly origin: string;
}

/**
 * The sender's first leg, kept until the answer arrives. The share and the
 * encapsulation key go to the relay when the transfer opens; the scalar and
 * the decapsulation key, made for this transfer alone, never leave the sender.
 */
export interface TransferOffer {
  readonly share: Uint8Array;
  readonly encapsulationKey: Uint8Array;
  readonly scalar: bigint;
  readonly decapsulationKey: Uint8Array;
}

/** The other side ended the transfer, or it expired. */
export class TransferEndedError extends Error {
  readonly reason: string;

  constructor(reason: string) {
    super(`transfer ended: ${reason}`);
    this.name = "TransferEndedError";
    this.reason = reason;
  }
}

/** The two sides used different codes. */
export class CodeMismatchError extends Error {
  constructor() {
    super("the code did not match");
    this.name = "CodeMismatchError";
  }
}

const encoder = new TextEncoder();
const AD_SENDER = encoder.encode("sender");
const AD_RECEIVER = encoder.encode("receiver");
const CONFIRM_INFO = encoder.encode("secretli transfer v2 confirm");
const PAYLOAD_INFO = encoder.encode("secretli transfer v2 payload");
const PAYLOAD_AAD_SUFFIX = encoder.encode("payload");

/** The link is padded to this size, so its length does not reach the relay. */
export const PAYLOAD_PLAINTEXT_BYTES = 512;
const LENGTH_PREFIX_BYTES = 2;
export const MAX_LINK_BYTES = PAYLOAD_PLAINTEXT_BYTES - LENGTH_PREFIX_BYTES;
const NONCE_BYTES = 24;
const TAG_BYTES = 16;
export const SEALED_PAYLOAD_BYTES = NONCE_BYTES + PAYLOAD_PLAINTEXT_BYTES + TAG_BYTES;
const CONFIRMATION_TAG_BYTES = 32;
const ISK_BYTES = 64;
/** The sender's ML-KEM-768 key in the offer leg. */
export const ENCAPSULATION_KEY_BYTES = 1184;
/** The receiver's ML-KEM-768 ciphertext in the answer leg; the sealed link is the other one. */
export const KEM_CIPHERTEXT_BYTES = 1088;
/**
 * The secret both sides get from ML-KEM, which joins CPace's key. It is no
 * share secret: that is what a link carries.
 */
export const KEM_SHARED_SECRET_BYTES = 32;

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/**
 * CPace's channel identifier: binds a run to this protocol version, its two
 * primitives and the site.
 */
export function channelIdentifier(origin: string): Uint8Array {
  return encoder.encode(`secretli-transfer-v2 ristretto255+mlkem768 ${origin}`);
}

export interface TransferKeys {
  readonly confirm: Uint8Array;
  readonly payload: Uint8Array;
}

/**
 * The confirmation and payload keys, from CPace's session key and ML-KEM's
 * shared secret together: HKDF-SHA512 over isk || ss, salted with the
 * session id. Both parts have a fixed length, so they are joined without a
 * length prefix.
 */
export function deriveTransferKeys(isk: Uint8Array, ss: Uint8Array, sid: Uint8Array): TransferKeys {
  if (isk.length !== ISK_BYTES || ss.length !== KEM_SHARED_SECRET_BYTES) {
    throw new Error(
      `key material of ${isk.length} and ${ss.length} bytes, want ${ISK_BYTES} and ${KEM_SHARED_SECRET_BYTES}`,
    );
  }
  const ikm = concat(isk, ss);
  return {
    confirm: hkdf(sha512, ikm, sid, CONFIRM_INFO, 32),
    payload: hkdf(sha512, ikm, sid, PAYLOAD_INFO, 32),
  };
}

/**
 * The receiver's proof that it derived the same key, over both shares, the
 * encapsulation key and the ciphertext. Every part has a fixed length.
 */
export function confirmationTag(
  key: Uint8Array,
  ya: Uint8Array,
  yb: Uint8Array,
  ek: Uint8Array,
  ct: Uint8Array,
): Uint8Array {
  return hmac(sha512, key, concat(AD_RECEIVER, ya, yb, ek, ct)).slice(0, CONFIRMATION_TAG_BYTES);
}

function payloadAad(sid: Uint8Array): Uint8Array {
  return concat(sid, PAYLOAD_AAD_SUFFIX);
}

function linkBytes(link: string): Uint8Array {
  const bytes = encoder.encode(link);
  if (bytes.length > MAX_LINK_BYTES) throw new Error("link is too long to transfer");
  return bytes;
}

/** Seals the link as nonce || ciphertext, always the same size. */
export function sealLink(key: Uint8Array, sid: Uint8Array, link: string): Uint8Array {
  const bytes = linkBytes(link);
  const plaintext = new Uint8Array(PAYLOAD_PLAINTEXT_BYTES);
  plaintext[0] = bytes.length >> 8;
  plaintext[1] = bytes.length & 0xff;
  plaintext.set(bytes, LENGTH_PREFIX_BYTES);
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
  return concat(nonce, xchacha20poly1305(key, nonce, payloadAad(sid)).encrypt(plaintext));
}

/** Opens a sealed link; any failure means the keys differed. */
export function openLink(key: Uint8Array, sid: Uint8Array, sealed: Uint8Array): string {
  if (sealed.length !== SEALED_PAYLOAD_BYTES) throw new CodeMismatchError();
  let plaintext: Uint8Array;
  try {
    const nonce = sealed.slice(0, NONCE_BYTES);
    plaintext = xchacha20poly1305(key, nonce, payloadAad(sid)).decrypt(sealed.slice(NONCE_BYTES));
  } catch {
    throw new CodeMismatchError();
  }
  const length = (plaintext[0] << 8) | plaintext[1];
  if (length > MAX_LINK_BYTES) throw new CodeMismatchError();
  return new TextDecoder().decode(
    plaintext.slice(LENGTH_PREFIX_BYTES, LENGTH_PREFIX_BYTES + length),
  );
}

/** Closes the relay without letting a failed close hide the real error. */
async function closeQuietly(
  relay: SenderRelay | ReceiverRelay,
  reason: TransferCloseReason,
): Promise<void> {
  try {
    await relay.close(reason);
  } catch {
    // The transfer may already be gone; the caller reports its own error.
  }
}

function generatorFor(party: TransferParty) {
  return calculateGenerator(
    transferPassword(party.words),
    channelIdentifier(party.origin),
    party.sid,
  );
}

/**
 * K from the other side's share, closing the transfer as a mismatch when the
 * share fails the draft's checks.
 */
async function sharedSecret(
  relay: SenderRelay | ReceiverRelay,
  scalar: bigint,
  peerShare: Uint8Array,
): Promise<Uint8Array> {
  try {
    return scalarMultVfy(scalar, peerShare);
  } catch (err) {
    if (!(err instanceof CPaceError)) throw err;
    await closeQuietly(relay, "mismatch");
    throw new CodeMismatchError();
  }
}

/**
 * The sender's first leg: its CPace share and a fresh ML-KEM-768 key pair,
 * made before the transfer exists.
 */
export function createOffer(party: TransferParty): TransferOffer {
  const scalar = sampleScalar();
  const kem = ml_kem768.keygen();
  return {
    share: cpaceShare(generatorFor(party), scalar),
    encapsulationKey: kem.publicKey,
    scalar,
    decapsulationKey: kem.secretKey,
  };
}

/**
 * Encapsulates against the sender's key with fresh randomness, which the
 * library draws. What is no encapsulation key closes the transfer as a
 * mismatch: a wrong size, or a key that fails FIPS 203's check (section
 * 7.2), which the library runs before it encapsulates.
 */
async function encapsulate(
  relay: ReceiverRelay,
  encapsulationKey: Uint8Array,
): Promise<{ ss: Uint8Array; ciphertext: Uint8Array }> {
  // A relay may hand on an offer without a key, as one of version 1 was.
  if (encapsulationKey?.length === ENCAPSULATION_KEY_BYTES) {
    try {
      const { sharedSecret, cipherText } = ml_kem768.encapsulate(encapsulationKey);
      return { ss: sharedSecret, ciphertext: cipherText };
    } catch {
      // Of the right size, so the library refused the key itself: one of its
      // coefficients is not below the modulus.
    }
  }
  await closeQuietly(relay, "mismatch");
  throw new CodeMismatchError();
}

/**
 * Sender role: hands the link over only after the receiver's confirmation
 * tag proves it typed the same code. A ciphertext of the wrong size is a
 * mismatch. One changed on the way needs no check of its own: decapsulating
 * it yields another shared secret (ML-KEM's implicit rejection), so the tag
 * differs.
 */
export async function sendLink(
  relay: SenderRelay,
  party: TransferParty,
  offer: TransferOffer,
  link: string,
): Promise<void> {
  linkBytes(link);
  const answer = await relay.awaitAnswer();
  const k = await sharedSecret(relay, offer.scalar, answer.share);
  // A relay may hand on an answer without a ciphertext, as one of version 1
  // was.
  if (answer.ciphertext?.length !== KEM_CIPHERTEXT_BYTES) {
    await closeQuietly(relay, "mismatch");
    throw new CodeMismatchError();
  }
  const ss = ml_kem768.decapsulate(answer.ciphertext, offer.decapsulationKey);
  const isk = cpaceIsk(party.sid, k, offer.share, AD_SENDER, answer.share, AD_RECEIVER);
  const keys = deriveTransferKeys(isk, ss, party.sid);
  const tag = confirmationTag(
    keys.confirm,
    offer.share,
    answer.share,
    offer.encapsulationKey,
    answer.ciphertext,
  );
  if (!equalBytes(answer.confirmation, tag)) {
    await closeQuietly(relay, "mismatch");
    throw new CodeMismatchError();
  }
  await relay.deliver(sealLink(keys.payload, party.sid, link));
}

/**
 * Receiver role: answers the offer, which is the sender's share and
 * encapsulation key as the relay handed them out, proving knowledge of the
 * code, then opens the link. An offer whose share or encapsulation key is
 * refused is a mismatch.
 */
export async function receiveLink(
  relay: ReceiverRelay,
  party: TransferParty,
  senderShare: Uint8Array,
  encapsulationKey: Uint8Array,
): Promise<string> {
  const scalar = sampleScalar();
  const share = cpaceShare(generatorFor(party), scalar);
  const k = await sharedSecret(relay, scalar, senderShare);
  const { ss, ciphertext } = await encapsulate(relay, encapsulationKey);
  const isk = cpaceIsk(party.sid, k, senderShare, AD_SENDER, share, AD_RECEIVER);
  const keys = deriveTransferKeys(isk, ss, party.sid);
  await relay.answer({
    share,
    ciphertext,
    confirmation: confirmationTag(keys.confirm, senderShare, share, encapsulationKey, ciphertext),
  });

  let sealed: Uint8Array;
  try {
    sealed = await relay.awaitDelivery();
  } catch (err) {
    if (err instanceof TransferEndedError && err.reason === "mismatch")
      throw new CodeMismatchError();
    throw err;
  }
  return openLink(keys.payload, party.sid, sealed);
}
