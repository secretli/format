import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import {
  calculateGenerator,
  cpaceIsk,
  cpaceShare,
  sampleScalar,
  scalarMultVfy,
} from "../src/cpace";
import {
  CodeMismatchError,
  channelIdentifier,
  confirmationTag,
  createOffer,
  deriveTransferKeys,
  ENCAPSULATION_KEY_BYTES,
  KEM_CIPHERTEXT_BYTES,
  KEM_SHARED_SECRET_BYTES,
  openLink,
  type ReceiverRelay,
  receiveLink,
  SEALED_PAYLOAD_BYTES,
  type SenderRelay,
  sealLink,
  sendLink,
  type TransferAnswer,
  type TransferCloseReason,
  TransferEndedError,
  type TransferParty,
} from "../src/transfer";
import { transferPassword } from "../src/transferWords";

const LINK = "https://secretli.example/s#AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";
const SID = crypto.getRandomValues(new Uint8Array(32));
const ORIGIN = "https://secretli.example";

/**
 * Both sides' views of one in-memory transfer, with the server's rules:
 * legs written once, delivering ends the transfer, a close the other side
 * sees, and waits that block until their leg exists.
 */
function relayPair() {
  let answer: TransferAnswer | null = null;
  let delivery: Uint8Array | null = null;
  let closed: string | null = null;
  let wake: Array<() => void> = [];
  const notify = () => {
    const waiting = wake;
    wake = [];
    for (const resolve of waiting) resolve();
  };
  // A written leg is handed out even after the transfer closed.
  async function waitFor<T>(read: () => T | null): Promise<T> {
    for (;;) {
      const value = read();
      if (value) return value;
      if (closed) throw new TransferEndedError(closed);
      await new Promise<void>((resolve) => wake.push(resolve));
    }
  }
  const close = async (reason: TransferCloseReason) => {
    closed ??= reason;
    notify();
  };

  const sender: SenderRelay = {
    awaitAnswer: () => waitFor(() => answer),
    async deliver(sealed) {
      if (closed) throw new TransferEndedError(closed);
      if (delivery) throw new Error("delivered twice");
      delivery = sealed;
      closed = "done";
      notify();
    },
    close,
  };
  const receiver: ReceiverRelay = {
    async answer(value) {
      if (closed) throw new TransferEndedError(closed);
      if (answer) throw new Error("answered twice");
      answer = value;
      notify();
    },
    awaitDelivery: () => waitFor(() => delivery),
    close,
  };

  return { sender, receiver, closedWith: () => closed, delivered: () => delivery !== null };
}

function party(words: [string, string], overrides: Partial<TransferParty> = {}): TransferParty {
  return { words, sid: SID, origin: ORIGIN, ...overrides };
}

/**
 * What a relay in the middle changes: the encapsulation key on its way to
 * the receiver, the answer on its way to the sender.
 */
interface Meddling {
  encapsulationKey?: (ek: Uint8Array) => Uint8Array;
  answer?: (answer: TransferAnswer) => TransferAnswer;
}

/**
 * Runs both roles: the sender with its words, the receiver with its own,
 * over a relay that may meddle with the legs.
 */
function handOver(
  relay: ReturnType<typeof relayPair>,
  sender: TransferParty,
  receiver: TransferParty,
  meddling: Meddling = {},
) {
  const offer = createOffer(sender);
  const change = meddling.answer ?? ((answer) => answer);
  const senderRelay: SenderRelay = {
    ...relay.sender,
    awaitAnswer: async () => change(await relay.sender.awaitAnswer()),
  };
  const ek = (meddling.encapsulationKey ?? ((key) => key))(offer.encapsulationKey);
  return Promise.allSettled([
    sendLink(senderRelay, sender, offer, LINK),
    receiveLink(relay.receiver, receiver, offer.share, ek),
  ]);
}

/** Neither side got or gave the link, and the transfer ended as a mismatch. */
function expectMismatch(
  relay: ReturnType<typeof relayPair>,
  [sent, received]: PromiseSettledResult<unknown>[],
) {
  expect(sent.status === "rejected" && sent.reason).toBeInstanceOf(CodeMismatchError);
  expect(received.status === "rejected" && received.reason).toBeInstanceOf(CodeMismatchError);
  expect(relay.closedWith()).toBe("mismatch");
  expect(relay.delivered()).toBe(false);
}

const SAME_WORDS = [party(["acid", "rocket"]), party(["acid", "rocket"])] as const;

const utf8 = (text: string) => new TextEncoder().encode(text);

/**
 * How many coefficients an ML-KEM-768 encapsulation key begins with: three
 * polynomials of 256, 12 bits each, before the seed.
 */
const KEM_COEFFICIENTS = 3 * 256;

/** An encapsulation key with one of its coefficients set. */
function withCoefficient(ek: Uint8Array, index: number, value: number): Uint8Array {
  const out = ek.slice();
  const at = Math.floor((index * 3) / 2);
  if (index % 2 === 0) {
    out[at] = value & 0xff;
    out[at + 1] = (out[at + 1] & 0xf0) | (value >> 8);
  } else {
    out[at] = (out[at] & 0x0f) | ((value & 0x0f) << 4);
    out[at + 1] = value >> 4;
  }
  return out;
}

/**
 * Version 1 of the transfer, CPace alone, as a client that was not updated
 * runs it: its channel identifier, its labels, its tag.
 */
function v1Share(p: TransferParty) {
  const generator = calculateGenerator(
    transferPassword(p.words),
    utf8(`secretli-transfer-v1 ${p.origin}`),
    p.sid,
  );
  const scalar = sampleScalar();
  return { scalar, share: cpaceShare(generator, scalar) };
}

/** The version 1 answer leg to a sender's share: no ciphertext. */
function v1Answer(p: TransferParty, senderShare: Uint8Array) {
  const { scalar, share } = v1Share(p);
  const k = scalarMultVfy(scalar, senderShare);
  const isk = cpaceIsk(p.sid, k, senderShare, utf8("sender"), share, utf8("receiver"));
  const confirm = hkdf(sha512, isk, p.sid, utf8("secretli transfer v1 confirm"), 32);
  const message = new Uint8Array([...utf8("receiver"), ...senderShare, ...share]);
  return { share, confirmation: hmac(sha512, confirm, message).slice(0, 32) };
}

describe("short-code transfer", () => {
  it("hands the link to a receiver who typed the same words", async () => {
    const relay = relayPair();

    const [sent, received] = await handOver(
      relay,
      party(["acid", "rocket"]),
      party(["acid", "rocket"]),
    );

    expect(sent.status).toBe("fulfilled");
    expect(received.status === "fulfilled" && received.value).toBe(LINK);
    expect(relay.closedWith()).toBe("done");
  });

  it("never delivers when the words differ, and both sides learn it", async () => {
    const relay = relayPair();

    const [sent, received] = await handOver(
      relay,
      party(["acid", "rocket"]),
      party(["acid", "robe"]),
    );

    expect(sent.status === "rejected" && sent.reason).toBeInstanceOf(CodeMismatchError);
    expect(received.status === "rejected" && received.reason).toBeInstanceOf(CodeMismatchError);
    expect(relay.closedWith()).toBe("mismatch");
    expect(relay.delivered()).toBe(false);
  });

  it("is bound to the site: a run for another origin does not match", async () => {
    const relay = relayPair();

    const [sent] = await handOver(
      relay,
      party(["acid", "rocket"]),
      party(["acid", "rocket"], { origin: "https://evil.example" }),
    );

    expect(sent.status === "rejected" && sent.reason).toBeInstanceOf(CodeMismatchError);
  });

  it("is bound to the transfer: another session id does not match", async () => {
    const relay = relayPair();

    const [sent] = await handOver(
      relay,
      party(["acid", "rocket"]),
      party(["acid", "rocket"], { sid: crypto.getRandomValues(new Uint8Array(32)) }),
    );

    expect(sent.status === "rejected" && sent.reason).toBeInstanceOf(CodeMismatchError);
  });

  it("refuses an offer that is no valid share, and ends the transfer", async () => {
    const relay = relayPair();

    const receiving = receiveLink(
      relay.receiver,
      party(["acid", "rocket"]),
      new Uint8Array(32).fill(255),
      createOffer(party(["acid", "rocket"])).encapsulationKey,
    );

    await expect(receiving).rejects.toBeInstanceOf(CodeMismatchError);
    expect(relay.closedWith()).toBe("mismatch");
  });

  it("refuses a link too long to transfer before waiting for an answer", async () => {
    const relay = relayPair();
    const sender = party(["acid", "rocket"]);

    await expect(
      sendLink(relay.sender, sender, createOffer(sender), "x".repeat(511)),
    ).rejects.toThrow(/too long/);
  });

  it("reports a transfer the sender cancelled", async () => {
    const relay = relayPair();
    const offer = createOffer(party(["acid", "rocket"]));
    const receiving = receiveLink(
      relay.receiver,
      party(["acid", "rocket"]),
      offer.share,
      offer.encapsulationKey,
    );

    await relay.sender.close("cancelled");

    await expect(receiving).rejects.toEqual(new TransferEndedError("cancelled"));
  });
});

describe("short-code transfer: the ML-KEM half", () => {
  it("makes a fresh encapsulation key for every offer", () => {
    const first = createOffer(party(["acid", "rocket"]));
    const second = createOffer(party(["acid", "rocket"]));

    expect(first.encapsulationKey.length).toBe(ENCAPSULATION_KEY_BYTES);
    expect(first.encapsulationKey).not.toEqual(second.encapsulationKey);
  });

  it("uses the sizes of ML-KEM-768, which are the library's", () => {
    expect(ENCAPSULATION_KEY_BYTES).toBe(1184);
    expect(KEM_CIPHERTEXT_BYTES).toBe(1088);
    expect(KEM_SHARED_SECRET_BYTES).toBe(32);
    expect(ml_kem768.lengths.publicKey).toBe(ENCAPSULATION_KEY_BYTES);
    expect(ml_kem768.lengths.cipherText).toBe(KEM_CIPHERTEXT_BYTES);
    const { sharedSecret } = ml_kem768.encapsulate(ml_kem768.keygen().publicKey);
    expect(sharedSecret.length).toBe(KEM_SHARED_SECRET_BYTES);
  });

  // A relay that swaps the key for its own learns the shared secret, but the
  // two sides then disagree on it and on the key in the tag.
  it("never delivers when the encapsulation key was substituted", async () => {
    const relay = relayPair();
    const other = ml_kem768.keygen().publicKey;

    const results = await handOver(relay, ...SAME_WORDS, { encapsulationKey: () => other });

    expectMismatch(relay, results);
  });

  // Not an error of its own: ML-KEM's implicit rejection gives the sender
  // another shared secret, so the tag differs.
  it.each([0, KEM_CIPHERTEXT_BYTES / 2, KEM_CIPHERTEXT_BYTES - 1])(
    "never delivers when the ciphertext was tampered with at byte %i",
    async (at) => {
      const relay = relayPair();

      const results = await handOver(relay, ...SAME_WORDS, {
        answer: (answer) => {
          const ciphertext = answer.ciphertext.slice();
          ciphertext[at] ^= 1;
          return { ...answer, ciphertext };
        },
      });

      expectMismatch(relay, results);
    },
  );

  it("never delivers a ciphertext made for another key", async () => {
    const relay = relayPair();
    const other = ml_kem768.keygen().publicKey;

    const results = await handOver(relay, ...SAME_WORDS, {
      answer: (answer) => ({ ...answer, ciphertext: ml_kem768.encapsulate(other).cipherText }),
    });

    expectMismatch(relay, results);
  });

  it.each([
    ["one short", (ct: Uint8Array) => ct.slice(0, KEM_CIPHERTEXT_BYTES - 1)],
    ["one long", (ct: Uint8Array) => new Uint8Array([...ct, 0])],
    ["empty", () => new Uint8Array(0)],
    ["missing", () => undefined as unknown as Uint8Array],
  ])("refuses a ciphertext of the wrong size: %s", async (_name, resize) => {
    const relay = relayPair();

    const results = await handOver(relay, ...SAME_WORDS, {
      answer: (answer) => ({ ...answer, ciphertext: resize(answer.ciphertext) }),
    });

    expectMismatch(relay, results);
  });

  const valid = createOffer(party(["acid", "rocket"]));
  // FIPS 203's check of an encapsulation key (section 7.2) refuses one with a
  // coefficient that is not below the modulus q = 3329: q itself is the first
  // such value, 0xfff the last that 12 bits hold.
  const Q = 3329;

  // One below q is still a key, so the cases sit on the boundary.
  it.each([0, KEM_COEFFICIENTS - 1])("takes a key whose coefficient %i is q - 1", (index) => {
    const ek = withCoefficient(valid.encapsulationKey, index, Q - 1);
    expect(() => ml_kem768.encapsulate(ek)).not.toThrow();
  });

  it.each([
    ["one short", valid.encapsulationKey.slice(0, ENCAPSULATION_KEY_BYTES - 1)],
    ["one long", new Uint8Array([...valid.encapsulationKey, 0])],
    ["empty", new Uint8Array(0)],
    ["missing", undefined as unknown as Uint8Array],
    ["a ciphertext instead", new Uint8Array(KEM_CIPHERTEXT_BYTES)],
    ["a coefficient of q", withCoefficient(valid.encapsulationKey, 0, Q)],
    ["a coefficient above q", withCoefficient(valid.encapsulationKey, 0, 0xfff)],
    ["the last coefficient at q", withCoefficient(valid.encapsulationKey, KEM_COEFFICIENTS - 1, Q)],
  ])("refuses an encapsulation key that is not one: %s", async (_name, ek) => {
    const relay = relayPair();
    let answered = false;
    const receiver: ReceiverRelay = {
      ...relay.receiver,
      async answer(answer) {
        answered = true;
        await relay.receiver.answer(answer);
      },
    };

    const receiving = receiveLink(receiver, party(["acid", "rocket"]), valid.share, ek);

    await expect(receiving).rejects.toBeInstanceOf(CodeMismatchError);
    expect(relay.closedWith()).toBe("mismatch");
    expect(answered).toBe(false);
  });

  // A version 1 receiver with the right words answers without a ciphertext.
  // The sender never falls back to CPace alone.
  it("never delivers to a version 1 receiver", async () => {
    const relay = relayPair();
    const p = party(["acid", "rocket"]);
    const offer = createOffer(p);
    await relay.receiver.answer({ ...v1Answer(p, offer.share), ciphertext: new Uint8Array(0) });

    await expect(sendLink(relay.sender, p, offer, LINK)).rejects.toBeInstanceOf(CodeMismatchError);
    expect(relay.closedWith()).toBe("mismatch");
    expect(relay.delivered()).toBe(false);
  });

  // Nor to one that does send a ciphertext but derives its keys as version 1
  // did: the channel identifier and the labels differ.
  it("never delivers to a version 1 receiver that adds a ciphertext", async () => {
    const relay = relayPair();
    const p = party(["acid", "rocket"]);
    const offer = createOffer(p);
    const ciphertext = ml_kem768.encapsulate(offer.encapsulationKey).cipherText;
    await relay.receiver.answer({ ...v1Answer(p, offer.share), ciphertext });

    await expect(sendLink(relay.sender, p, offer, LINK)).rejects.toBeInstanceOf(CodeMismatchError);
    expect(relay.delivered()).toBe(false);
  });

  // A version 1 sender offers a share and no encapsulation key. The receiver
  // answers nothing, so it proves nothing about the words to a peer that
  // could not keep a recording closed.
  it("never answers a version 1 sender", async () => {
    const relay = relayPair();
    const p = party(["acid", "rocket"]);

    const receiving = receiveLink(relay.receiver, p, v1Share(p).share, new Uint8Array(0));

    await expect(receiving).rejects.toBeInstanceOf(CodeMismatchError);
    expect(relay.closedWith()).toBe("mismatch");
  });

  it("needs both secrets for the keys", () => {
    const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
    const isk = random(64);
    const ss = random(32);
    const keys = deriveTransferKeys(isk, ss, SID);

    for (const other of [
      deriveTransferKeys(isk, random(32), SID),
      deriveTransferKeys(random(64), ss, SID),
      deriveTransferKeys(isk, ss, random(32)),
    ]) {
      expect(other.confirm).not.toEqual(keys.confirm);
      expect(other.payload).not.toEqual(keys.payload);
    }
    // Joined without a length prefix, so the sizes are fixed.
    expect(() => deriveTransferKeys(isk, new Uint8Array(0), SID)).toThrow(/key material/);
    expect(() => deriveTransferKeys(isk, ss.slice(1), SID)).toThrow(/key material/);
    expect(() => deriveTransferKeys(isk.slice(1), ss, SID)).toThrow(/key material/);
  });

  it("covers the encapsulation key and the ciphertext with the tag", () => {
    const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
    const [key, ya, yb] = [random(32), random(32), random(32)];
    const ek = random(ENCAPSULATION_KEY_BYTES);
    const ct = random(KEM_CIPHERTEXT_BYTES);
    const tag = confirmationTag(key, ya, yb, ek, ct);
    const otherEk = ek.slice();
    const otherCt = ct.slice();
    otherEk[ENCAPSULATION_KEY_BYTES - 1] ^= 1;
    otherCt[KEM_CIPHERTEXT_BYTES - 1] ^= 1;

    expect(tag.length).toBe(32);
    expect(confirmationTag(key, ya, yb, otherEk, ct)).not.toEqual(tag);
    expect(confirmationTag(key, ya, yb, ek, otherCt)).not.toEqual(tag);
  });

  it("names the version and both primitives in the channel identifier", () => {
    expect(new TextDecoder().decode(channelIdentifier("https://secretli.app"))).toBe(
      "secretli-transfer-v2 ristretto255+mlkem768 https://secretli.app",
    );
  });
});

describe("sealed link payload", () => {
  const keys = deriveTransferKeys(
    crypto.getRandomValues(new Uint8Array(64)),
    crypto.getRandomValues(new Uint8Array(32)),
    SID,
  );

  it("round-trips and always has the same size", () => {
    const short = sealLink(keys.payload, SID, "https://a.example/s#x");
    const long = sealLink(keys.payload, SID, LINK);

    expect(short.length).toBe(SEALED_PAYLOAD_BYTES);
    expect(long.length).toBe(SEALED_PAYLOAD_BYTES);
    expect(openLink(keys.payload, SID, long)).toBe(LINK);
  });

  it("rejects a tampered payload, another session and a wrong size", () => {
    const sealed = sealLink(keys.payload, SID, LINK);
    const tampered = sealed.slice();
    tampered[40] ^= 1;

    expect(() => openLink(keys.payload, SID, tampered)).toThrow(CodeMismatchError);
    expect(() => openLink(keys.payload, new Uint8Array(32), sealed)).toThrow(CodeMismatchError);
    expect(() => openLink(keys.payload, SID, sealed.slice(1))).toThrow(CodeMismatchError);
  });

  it("refuses a link longer than the padded payload", () => {
    expect(() => sealLink(keys.payload, SID, "x".repeat(511))).toThrow(/too long/);
  });

  it("derives separate confirmation and payload keys", () => {
    expect(keys.confirm).not.toEqual(keys.payload);
  });
});
