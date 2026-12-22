import { readFileSync } from "node:fs";
import path from "node:path";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { base64UrlDecode, base64UrlEncode } from "../src/base64";
import {
  BUNDLE_CHUNK_OVERHEAD_BYTES,
  bundleChunkNonce,
  CURRENT_PASSWORD_KDF,
  KeySet,
  type PasswordKdf,
  type SecretMeta,
  UnknownPasswordKdfError,
} from "../src/encryption";

// Data sealed as the one chunk of a bundle, with a fixed prefix, and opened again.
const PREFIX = Uint8Array.from({ length: 16 }, (_, i) => i);
const sealChunk = (ks: KeySet, text: string) =>
  ks.encryptBundleChunk(PREFIX, 0, true, new TextEncoder().encode(text));
const openChunk = (ks: KeySet, chunk: Uint8Array) =>
  new TextDecoder().decode(ks.decryptBundleChunk(PREFIX, 0, true, chunk));

// Password tests run the real scrypt derivation: well under a second locally,
// but up to and past the 5 s default on a busy CI runner. Those that are not
// about the derivation itself use version 2's, an eighth of the work.
const SCRYPT_TESTS = { timeout: 30_000 };

describe("KeySet", () => {
  describe("generateRandom", () => {
    it("creates a keyset with non-empty encoded fields", async () => {
      const ks = await KeySet.generateRandom();
      const encoded = ks.getEncoded();
      expect(encoded.shareSecret).toBeTruthy();
      expect(encoded.publicID).toBeTruthy();
      expect(encoded.metadataToken).toBeTruthy();
      expect(encoded.blobToken).toBeTruthy();
      expect(encoded.deletionToken).toBeTruthy();
    });

    it("generates unique keysets each time", async () => {
      const a = await KeySet.generateRandom();
      const b = await KeySet.generateRandom();
      expect(a.getEncoded().shareSecret).not.toBe(b.getEncoded().shareSecret);
    });
  });

  describe("fromShareSecret", () => {
    it("rejects share secrets that are not 32 bytes", async () => {
      await expect(KeySet.fromShareSecret(base64UrlEncode(new Uint8Array(31)))).rejects.toThrow(
        "invalid share secret",
      );
      await expect(KeySet.fromShareSecret("")).rejects.toThrow("invalid share secret");
      await expect(
        KeySet.fromShareSecret(base64UrlEncode(new Uint8Array(32))),
      ).resolves.toBeInstanceOf(KeySet);
    });
  });

  describe("encryptMeta/decryptMeta", () => {
    it("round-trips text metadata", async () => {
      const ks = await KeySet.generateRandom();
      const meta = { type: "text" as const, password_protected: false };
      const envelope = await ks.encryptMeta(meta);
      const decrypted = await ks.decryptMeta(envelope);
      expect(decrypted).toEqual(meta);
    });

    it("round-trips bundle metadata", async () => {
      const ks = await KeySet.generateRandom();
      const meta = {
        type: "bundle" as const,
        password_protected: true,
        password_kdf: CURRENT_PASSWORD_KDF,
      };
      const envelope = await ks.encryptMeta(meta);
      const decrypted = await ks.decryptMeta(envelope);
      expect(decrypted).toEqual(meta);
    });

    it("writes the current derivation, named or not, and no other", async () => {
      const ks = await KeySet.generateRandom();
      const envelope = await ks.encryptMeta({ type: "text", password_protected: true });
      expect(await ks.decryptMeta(envelope)).toEqual({
        type: "text",
        password_protected: true,
        password_kdf: "scrypt-14",
      });
      for (const meta of [
        { type: "text", password_protected: true, password_kdf: "scrypt-17" },
        { type: "text", password_protected: false, password_kdf: "scrypt-14" },
      ] as const) {
        await expect(ks.encryptMeta(meta)).rejects.toThrow("password derivation");
      }
    });

    it("produces v2$nonce$ciphertext format, with a password and without", async () => {
      const ks = await KeySet.generateRandom();
      for (const password_protected of [false, true]) {
        const envelope = await ks.encryptMeta({ type: "text", password_protected });
        const parts = envelope.split("$");
        expect(parts).toHaveLength(3);
        expect(parts[0]).toBe("v2");
      }
    });

    it("rejects invalid envelope format", async () => {
      const ks = await KeySet.generateRandom();
      await expect(ks.decryptMeta("bad-format")).rejects.toThrow(
        "invalid metadata envelope format",
      );
    });
  });

  describe("fromShareSecret", () => {
    it("derives the same IDs and tokens from the share secret", async () => {
      const original = await KeySet.generateRandom();
      const encoded = original.getEncoded();

      const restored = await KeySet.fromShareSecret(encoded.shareSecret);
      const restoredEncoded = restored.getEncoded();

      expect(restoredEncoded.publicID).toBe(encoded.publicID);
      expect(restoredEncoded.metadataToken).toBe(encoded.metadataToken);
      expect(restoredEncoded.blobToken).toBe(encoded.blobToken);
    });

    it("can decrypt a chunk sealed by the original keyset", async () => {
      const original = await KeySet.generateRandom();
      const chunk = sealChunk(original, "secret message");

      const restored = await KeySet.fromShareSecret(original.getEncoded().shareSecret);
      expect(openChunk(restored, chunk)).toBe("secret message");
    });

    it("can decrypt metadata encrypted by the original keyset", async () => {
      const original = await KeySet.generateRandom();
      const meta = { type: "bundle" as const, password_protected: false };
      const envelope = await original.encryptMeta(meta);

      const restored = await KeySet.fromShareSecret(original.getEncoded().shareSecret);
      const decrypted = await restored.decryptMeta(envelope);
      expect(decrypted).toEqual(meta);
    });
  });

  describe("fromShareSecret with password", SCRYPT_TESTS, () => {
    // Pinned to what existing links derive: any change to a password key
    // derivation would lock every share protected with it out.
    it.each([
      ["scrypt-14", "NTy8bKx4HqQl5hYppfexV7RGrA0M3UbJueugqsVeG-w"],
      ["scrypt-17", "ZrXh1Cbecyzt--b-GKbPxaxk_L9yu-X6LAXkYvBtwMA"],
    ] as const)("derives the same keys as before with %s", async (kdf, blobToken) => {
      const shareSecret = base64UrlEncode(Uint8Array.from({ length: 32 }, (_, i) => i));
      expect(shareSecret).toBe("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");

      const ks = await KeySet.fromShareSecret(shareSecret, "correct horse battery staple", kdf);

      expect(ks.getEncoded()).toMatchObject({
        publicID: "gTqWSKubP-RW3j-tZxyMBQ",
        metadataToken: "upt3zqqpEe7dfskJqEb2rLwnYZHkKscHbfK4r0U_O7o",
        blobToken,
      });
    });

    it("needs a derivation from its table for a password", async () => {
      const { shareSecret } = (await KeySet.generateRandom()).getEncoded();
      // @ts-expect-error The compiler asks for it as well.
      await expect(KeySet.fromShareSecret(shareSecret, "pw")).rejects.toBeInstanceOf(
        UnknownPasswordKdfError,
      );
      // "scrypt-40" would take a petabyte if its number were used.
      for (const kdf of ["", "scrypt-18", "scrypt-40", "constructor"]) {
        await expect(
          KeySet.fromShareSecret(shareSecret, "pw", kdf as PasswordKdf),
        ).rejects.toBeInstanceOf(UnknownPasswordKdfError);
      }
    });

    it("lets timers run while it derives", async () => {
      const { shareSecret } = (await KeySet.generateRandom()).getEncoded();
      let ticks = 0;
      const timer = setInterval(() => ticks++, 1);
      await KeySet.fromShareSecret(shareSecret, "pw", "scrypt-17");
      clearInterval(timer);
      expect(ticks).toBeGreaterThan(3);
    });

    it("derives keys with password and can decrypt own data", async () => {
      const original = await KeySet.generateRandom();
      const shareSecret = original.getEncoded().shareSecret;

      const withPw = await KeySet.fromShareSecret(shareSecret, "my-password", "scrypt-14");
      const chunk = sealChunk(withPw, "password-protected secret");

      const restored = await KeySet.fromShareSecret(shareSecret, "my-password", "scrypt-14");
      expect(openChunk(restored, chunk)).toBe("password-protected secret");
    });

    it("keeps public metadata identifiers stable across different passwords", async () => {
      const original = await KeySet.generateRandom();
      const shareSecret = original.getEncoded().shareSecret;

      const ks1 = await KeySet.fromShareSecret(shareSecret, "password-a", "scrypt-14");
      const ks2 = await KeySet.fromShareSecret(shareSecret, "password-b", "scrypt-14");

      expect(ks1.getEncoded().publicID).toBe(ks2.getEncoded().publicID);
      expect(ks1.getEncoded().metadataToken).toBe(ks2.getEncoded().metadataToken);
      expect(ks1.getEncoded().blobToken).not.toBe(ks2.getEncoded().blobToken);
    });

    it("password-derived blob tokens differ from no-password blob tokens", async () => {
      const original = await KeySet.generateRandom();
      const shareSecret = original.getEncoded().shareSecret;

      const noPw = await KeySet.fromShareSecret(shareSecret);
      const withPw = await KeySet.fromShareSecret(shareSecret, "some-password", "scrypt-14");

      expect(noPw.getEncoded().publicID).toBe(withPw.getEncoded().publicID);
      expect(noPw.getEncoded().metadataToken).toBe(withPw.getEncoded().metadataToken);
      expect(noPw.getEncoded().blobToken).not.toBe(withPw.getEncoded().blobToken);
    });

    it("wrong password cannot decrypt data", async () => {
      const original = await KeySet.generateRandom();
      const shareSecret = original.getEncoded().shareSecret;

      const withPw = await KeySet.fromShareSecret(shareSecret, "correct-password", "scrypt-14");
      const chunk = sealChunk(withPw, "secret");

      const wrongPw = await KeySet.fromShareSecret(shareSecret, "wrong-password", "scrypt-14");
      expect(() => openChunk(wrongPw, chunk)).toThrow();
    });
  });

  describe("password-protected workflow", SCRYPT_TESTS, () => {
    it("metadata encrypted with base key, data with password key", async () => {
      const keySet = await KeySet.generateRandom();
      const shareSecret = keySet.getEncoded().shareSecret;

      // Create: metadata with base key, data with password key
      const meta = { type: "text" as const, password_protected: true };
      const encryptedMeta = await keySet.encryptMeta(meta);
      const passwordKeySet = await KeySet.fromShareSecret(shareSecret, "the-password", "scrypt-14");
      const chunk = sealChunk(passwordKeySet, "secret data");

      // Retrieve: decrypt metadata with base key (no password needed)
      const restored = await KeySet.fromShareSecret(shareSecret);
      const decryptedMeta = await restored.decryptMeta(encryptedMeta);
      expect(decryptedMeta.password_protected).toBe(true);
      expect(restored.getEncoded().blobToken).not.toBe(passwordKeySet.getEncoded().blobToken);
      expect(() => openChunk(restored, chunk)).toThrow();

      // Decrypt data with password key
      const restoredPw = await KeySet.fromShareSecret(shareSecret, "the-password", "scrypt-14");
      expect(openChunk(restoredPw, chunk)).toBe("secret data");

      // Wrong password fails
      const wrongPw = await KeySet.fromShareSecret(shareSecret, "wrong", "scrypt-14");
      expect(() => openChunk(wrongPw, chunk)).toThrow();
    });
  });

  describe("AAD enforcement", () => {
    it("rejects decryption with a different KeySet (different publicID)", async () => {
      const ksA = await KeySet.generateRandom();
      const ksB = await KeySet.generateRandom();

      const meta = { type: "text" as const, password_protected: false };
      const envelope = await ksA.encryptMeta(meta);
      await expect(ksB.decryptMeta(envelope)).rejects.toThrow();
    });

    it("rejects chunk decryption with a different KeySet", async () => {
      const ksA = await KeySet.generateRandom();
      const ksB = await KeySet.generateRandom();

      const chunk = sealChunk(ksA, "data");
      expect(() => openChunk(ksB, chunk)).toThrow();
    });
  });

  describe("old envelope rejection", () => {
    it("rejects v1 metadata envelopes", async () => {
      const ks = await KeySet.generateRandom();
      const nonce = base64UrlEncode(crypto.getRandomValues(new Uint8Array(12)));
      const ciphertext = base64UrlEncode(new TextEncoder().encode("ciphertext"));

      await expect(ks.decryptMeta(`v1$${nonce}$${ciphertext}`)).rejects.toThrow(
        "invalid metadata envelope format",
      );
    });
  });

  describe("envelope contents", () => {
    const shareSecret = base64UrlEncode(Uint8Array.from({ length: 32 }, (_, i) => i));

    /**
     * The envelope's cipher with keys derived here, apart from KeySet. The version is the
     * one it is sealed as, whatever its label says.
     */
    function metaCipher(version: string, nonce: Uint8Array) {
      const secret = base64UrlDecode(shareSecret);
      const label = (name: string) => new TextEncoder().encode(`secretli:derivation:v1:${name}`);
      const metaKey = hkdf(sha512, secret, undefined, label("meta_key"), 32);
      const publicID = hkdf(sha512, secret, undefined, label("public_id"), 16);
      const purpose = version === "v2" ? "meta" : `meta:${version}`;
      const aad = new Uint8Array([...publicID, ...new TextEncoder().encode(purpose)]);
      return xchacha20poly1305(metaKey, nonce, aad);
    }

    /** Opens an envelope: the plaintext, padding included. */
    function openEnvelope(envelope: string, version = "v3"): Uint8Array {
      const [, nonce, ciphertext] = envelope.split("$");
      return metaCipher(version, base64UrlDecode(nonce)).decrypt(base64UrlDecode(ciphertext));
    }

    /** Seals any plaintext as an envelope, as a writer that broke the format would. */
    function sealEnvelope(version: string, plaintext: string | Uint8Array): string {
      const bytes = typeof plaintext === "string" ? new TextEncoder().encode(plaintext) : plaintext;
      const nonce = Uint8Array.from({ length: 24 }, (_, i) => i);
      const ciphertext = metaCipher(version, nonce).encrypt(bytes);
      return `${version}$${base64UrlEncode(nonce)}$${base64UrlEncode(ciphertext)}`;
    }

    // spec/vectors/envelopes.json: metadata envelopes and what a reader must make of them.
    // The Go reader's tests read the same file.
    describe("the envelope vectors", SCRYPT_TESTS, () => {
      interface EnvelopeCase {
        name: string;
        envelope: string;
        sealed_as: string;
        json: string;
        refused?: "does_not_open" | "unknown_password_kdf" | "invalid";
        type?: string;
        password_protected?: boolean;
        blob_token?: string;
      }
      const vectors: { share_secret: string; password: string; cases: EnvelopeCase[] } = JSON.parse(
        readFileSync(path.join(__dirname, "../../spec/vectors/envelopes.json"), "utf8"),
      );

      it("are for the share secret of these tests", () => {
        expect(vectors.share_secret).toBe(shareSecret);
      });

      it.each(vectors.cases.map((c) => [c.name, c] as const))("%s", async (_, c) => {
        // The file says what is in the envelope; hold it to that.
        const sealed = new TextDecoder().decode(openEnvelope(c.envelope, c.sealed_as));
        expect(sealed.replace(/ +$/, "")).toBe(c.json);

        const ks = await KeySet.fromShareSecret(shareSecret);
        if (c.refused) {
          const err = await ks.decryptMeta(c.envelope).then(
            (meta) => expect.fail(`opened as ${JSON.stringify(meta)}`),
            (reason: unknown) => reason as Error,
          );
          const isUnknown = err instanceof UnknownPasswordKdfError;
          const isInvalid = err.message.startsWith("invalid metadata envelope");
          expect([isUnknown, isInvalid]).toEqual([
            c.refused === "unknown_password_kdf",
            c.refused === "invalid",
          ]);
          return;
        }
        const meta = await ks.decryptMeta(c.envelope);
        expect(meta).toMatchObject({ type: c.type, password_protected: c.password_protected });
        const blob = meta.password_protected
          ? await KeySet.fromShareSecret(shareSecret, vectors.password, meta.password_kdf)
          : ks;
        expect(blob.getEncoded().blobToken).toBe(c.blob_token);
      });
    });

    it("pads every ordinary envelope to 740 characters", async () => {
      const ks = await KeySet.fromShareSecret(shareSecret);
      for (const meta of [
        { type: "text", password_protected: false },
        { type: "bundle", password_protected: true, password_kdf: CURRENT_PASSWORD_KDF },
      ] as const) {
        const envelope = await ks.encryptMeta(meta);
        expect(envelope.length).toBe(740);
        const { type, password_protected } = meta;
        const json = JSON.stringify({ type, password_protected });
        expect(new TextDecoder().decode(openEnvelope(envelope, "v2"))).toBe(
          json + " ".repeat(512 - json.length),
        );
        await expect(ks.decryptMeta(envelope)).resolves.toEqual(meta);
      }
    });

    it("writes only the fields it knows", async () => {
      const ks = await KeySet.fromShareSecret(shareSecret);
      const old = { type: "bundle", password_protected: false, bundle_name: "secret.txt" };
      const envelope = await ks.encryptMeta(old as SecretMeta);
      expect(new TextDecoder().decode(openEnvelope(envelope, "v2")).trimEnd()).toBe(
        '{"type":"bundle","password_protected":false}',
      );
    });

    it("stops where the server's limit would", async () => {
      const ks = await KeySet.fromShareSecret(shareSecret);
      const around = '{"type":"","password_protected":false}'.length;
      // At 6,000 bytes the JSON would round to 6,144: the envelope stops at 8,192.
      for (const [json, plaintext, characters] of [
        [6000, 6101, 8192],
        [6101, 6101, 8192],
        [6200, 6200, 8324],
        [513, 544, 783],
      ]) {
        const meta = { type: "x".repeat(json - around), password_protected: false };
        const envelope = await ks.encryptMeta(meta as unknown as SecretMeta);
        expect(openEnvelope(envelope, "v2").length).toBe(plaintext);
        expect(envelope.length).toBe(characters);
        // A type no reader knows: the envelope is written, but not opened.
        await expect(ks.decryptMeta(envelope)).rejects.toThrow("invalid metadata envelope");
      }
    });

    it("opens only JSON of the envelope's shape", async () => {
      const ks = await KeySet.fromShareSecret(shareSecret);
      // For version 3, a secret with a password names its derivation as well.
      const inVersion3 = (plaintext: string) =>
        plaintext.replace(
          '"password_protected":true',
          '"password_protected":true,"password_kdf":"scrypt-17"',
        );
      for (const [plaintext, meta] of [
        ['{"type":"text","password_protected":false}', { type: "text", password_protected: false }],
        [
          '{"type":"bundle","password_protected":true}   ',
          { type: "bundle", password_protected: true },
        ],
        [
          '{"password_protected":false,"type":"text","bundle_name":"x","new":[1]}',
          { type: "text", password_protected: false },
        ],
        [
          '{"type":"text","type":"bundle","password_protected":false}',
          { type: "bundle", password_protected: false },
        ],
      ] as const) {
        await expect(ks.decryptMeta(sealEnvelope("v2", plaintext))).resolves.toEqual(
          meta.password_protected ? { ...meta, password_kdf: "scrypt-14" } : meta,
        );
        await expect(ks.decryptMeta(sealEnvelope("v3", inVersion3(plaintext)))).resolves.toEqual(
          meta.password_protected ? { ...meta, password_kdf: "scrypt-17" } : meta,
        );
      }
      for (const plaintext of [
        "null",
        "[]",
        '"text"',
        "{}",
        '{"type":"text"}',
        '{"password_protected":false}',
        '{"type":"note","password_protected":false}',
        '{"type":null,"password_protected":false}',
        '{"type":1,"password_protected":false}',
        '{"TYPE":"text","password_protected":false}',
        '{"type":"text","Password_Protected":false}',
        '{"type":"text","password_protected":"no"}',
        '{"type":"text","password_protected":0}',
        '{"type":"text","password_protected":null}',
        '{"__proto__":{"type":"text","password_protected":false}}',
        '\ufeff{"type":"text","password_protected":false}',
        new Uint8Array([
          ...new TextEncoder().encode('{"type":"text","password_protected":false,"x":"'),
          0xff,
          ...new TextEncoder().encode('"}'),
        ]),
      ]) {
        for (const version of ["v2", "v3"]) {
          await expect(ks.decryptMeta(sealEnvelope(version, plaintext))).rejects.toThrow(
            "invalid metadata envelope",
          );
        }
      }
    });

    it("refuses an envelope whose base64url is not canonical", async () => {
      const ks = await KeySet.fromShareSecret(shareSecret);
      const envelope = sealEnvelope("v3", '{"type":"text","password_protected":false}');
      const [version, nonce, ciphertext] = envelope.split("$");
      await expect(ks.decryptMeta(envelope)).resolves.toBeTruthy();
      // 58 bytes of ciphertext leave four unused bits in the last character.
      const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
      const spareBit = alphabet[alphabet.indexOf(ciphertext.slice(-1)) | 1];
      for (const broken of [
        `${version}$${nonce}=$${ciphertext}`,
        `${version}$${nonce}$${ciphertext} `,
        `${version}$${nonce}$+${ciphertext.slice(1)}`,
        `${version}$${nonce}$${ciphertext.slice(0, -1)}${spareBit}`,
      ]) {
        await expect(ks.decryptMeta(broken)).rejects.toThrow("invalid metadata envelope format");
      }
    });
  });

  describe("bundle chunks", () => {
    const prefix = Uint8Array.from({ length: 16 }, (_, i) => 0xa0 + i);

    it("lays out the nonce as prefix, seven bytes of index and the last flag", () => {
      expect(Array.from(bundleChunkNonce(prefix, 0x0102030405, true))).toEqual([
        ...prefix,
        0,
        0,
        1,
        2,
        3,
        4,
        5,
        1,
      ]);
      expect(Array.from(bundleChunkNonce(prefix, Number.MAX_SAFE_INTEGER, false))).toEqual([
        ...prefix,
        0x1f,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0,
      ]);
      expect(() => bundleChunkNonce(prefix, -1, false)).toThrow("chunk index out of range");
      expect(() => bundleChunkNonce(prefix, 1.5, false)).toThrow("chunk index out of range");
      expect(() => bundleChunkNonce(prefix.subarray(1), 0, false)).toThrow("16 bytes");
    });

    it("seals as FORMAT.md section 5 says and opens only in place", async () => {
      const shareSecret = base64UrlEncode(Uint8Array.from({ length: 32 }, (_, i) => 7 * i));
      const ks = await KeySet.fromShareSecret(shareSecret);
      const plaintext = new TextEncoder().encode("a piece of the stream");
      const chunk = ks.encryptBundleChunk(prefix, 3, false, plaintext);
      expect(chunk.length).toBe(plaintext.length + BUNDLE_CHUNK_OVERHEAD_BYTES);

      const secret = base64UrlDecode(shareSecret);
      const label = (name: string) => new TextEncoder().encode(`secretli:derivation:v1:${name}`);
      const blobKey = hkdf(sha512, secret, undefined, label("blob_key"), 32);
      const publicID = hkdf(sha512, secret, undefined, label("public_id"), 16);
      const aad = new Uint8Array([
        ...publicID,
        ...new TextEncoder().encode("bundle"),
        0,
        ...new TextEncoder().encode("stream:v3"),
      ]);
      const nonce = new Uint8Array([...prefix, 0, 0, 0, 0, 0, 0, 3, 0]);
      expect(xchacha20poly1305(blobKey, nonce, aad).encrypt(plaintext)).toEqual(chunk);

      expect(ks.decryptBundleChunk(prefix, 3, false, chunk)).toEqual(plaintext);
      expect(() => ks.decryptBundleChunk(prefix, 4, false, chunk)).toThrow();
      expect(() => ks.decryptBundleChunk(prefix, 3, true, chunk)).toThrow();
      expect(() =>
        ks.decryptBundleChunk(
          prefix.map((b) => b ^ 1),
          3,
          false,
          chunk,
        ),
      ).toThrow();
      expect(() => ks.decryptBundleChunk(prefix, 3, false, chunk.subarray(0, 15))).toThrow(
        "invalid bundle chunk",
      );
      const other = await KeySet.fromShareSecret(shareSecret, "a password", "scrypt-14");
      expect(() => other.decryptBundleChunk(prefix, 3, false, chunk)).toThrow();
    });
  });
});
