import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { scryptAsync } from "@noble/hashes/scrypt.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { base64UrlDecode, base64UrlEncode } from "./base64.js";
import { padme } from "./padme.js";

export interface EncodedKeySet {
  readonly shareSecret: string;
  readonly publicID: string;
  readonly metadataToken: string;
  readonly blobToken: string;
  readonly deletionToken: string;
}

/**
 * Names the derivation that turns a password into the material of the blob keys.
 * decryptMeta says which one a secret was made with, and fromShareSecret needs to be told:
 * with another one, the right password derives the wrong token. A name stands for fixed
 * parameters that only this package knows; nothing read from an envelope ever sets a cost.
 *
 * - `scrypt-14`: scrypt with N = 2^14, r = 8, p = 1, the derivation of every version 2
 *   envelope. The format has no name for it, so a version 3 envelope that says "scrypt-14"
 *   is refused like any unknown one.
 * - `scrypt-17`: scrypt with N = 2^17, r = 8, p = 1, which takes 128 MiB of memory.
 */
export type PasswordKdf = "scrypt-14" | "scrypt-17";

/** The derivation new secrets are made with. */
export const CURRENT_PASSWORD_KDF: PasswordKdf = "scrypt-14";

/** What scrypt's N is for each derivation. A Map, so that no name finds an inherited property. */
const SCRYPT_N: ReadonlyMap<string, number> = new Map<PasswordKdf, number>([
  ["scrypt-14", 2 ** 14],
  ["scrypt-17", 2 ** 17],
]);

/**
 * A password derivation this package does not know. From decryptMeta it means that a newer
 * version made the secret: no password can be tried here, and trying one would only use up
 * one of the few the server allows.
 */
export class UnknownPasswordKdfError extends Error {
  constructor() {
    super("unknown password derivation");
    this.name = "UnknownPasswordKdfError";
  }
}

/**
 * The metadata envelope: what anyone with the link can read. With a password it says how
 * that is derived, to hand to fromShareSecret. The files' names are only in the bundle; old
 * envelopes also carry bundle_name, which readers ignore.
 */
export type SecretMeta =
  | { readonly type: "text" | "bundle"; readonly password_protected: false }
  | {
      readonly type: "text" | "bundle";
      readonly password_protected: true;
      readonly password_kdf: PasswordKdf;
    };

/**
 * What a writer says about a secret. It may leave the derivation out: encryptMeta writes
 * the current one.
 */
export interface SecretMetaInput {
  readonly type: SecretMeta["type"];
  readonly password_protected: boolean;
  readonly password_kdf?: PasswordKdf;
}

const ENVELOPE_VERSION = "v3";
const OLD_ENVELOPE_VERSION = "v2";
/** What encryptMeta writes: still version 2, until every client reads version 3 (FORMAT.md section 4). */
const WRITTEN_VERSION = OLD_ENVELOPE_VERSION;
const DERIVATION_VERSION = "v1";
const DERIVATION_PREFIX = `secretli:derivation:${DERIVATION_VERSION}`;
/** XChaCha20-Poly1305's nonce: stored in the envelope, worked out for a chunk. */
const NONCE_LENGTH = 24;
const POLY1305_TAG_LENGTH = 16;

export const SHARE_SECRET_LENGTH = 32;
/** The random prefix in front of a bundle, which every chunk's nonce begins with. */
export const BUNDLE_PREFIX_LENGTH = 16;
/** What a bundle chunk adds to its plaintext: the Poly1305 tag. The nonce is not stored. */
export const BUNDLE_CHUNK_OVERHEAD_BYTES = POLY1305_TAG_LENGTH;
/** The envelope's padded plaintext: 512 bytes at least, at most what 8,192 characters hold. */
const META_MIN_PADDED = 512;
const META_MAX_PADDED = 6101;
const STREAM_AAD_SUFFIX = new TextEncoder().encode("stream:v3");

function buildAad(publicID: Uint8Array, purpose: string): Uint8Array {
  const suffix = new TextEncoder().encode(purpose);
  const aad = new Uint8Array(publicID.length + suffix.length);
  aad.set(publicID, 0);
  aad.set(suffix, publicID.length);
  return aad;
}

/**
 * public_id || "meta:v3", so that an envelope opens only as the version it was sealed as.
 * Version 2 has public_id || "meta".
 */
function metaAad(publicID: Uint8Array, version: string): Uint8Array {
  return buildAad(publicID, version === OLD_ENVELOPE_VERSION ? "meta" : `meta:${version}`);
}

export class KeySet {
  private readonly shareSecret: Uint8Array;
  private readonly metaKey: Uint8Array;
  private readonly blobKey: Uint8Array;
  private readonly publicID: Uint8Array;
  private readonly metadataToken: Uint8Array;
  private readonly blobToken: Uint8Array;
  private readonly deletionToken: Uint8Array;

  private constructor(
    shareSecret: Uint8Array,
    metaKey: Uint8Array,
    blobKey: Uint8Array,
    publicID: Uint8Array,
    metadataToken: Uint8Array,
    blobToken: Uint8Array,
    deletionToken: Uint8Array,
  ) {
    this.shareSecret = shareSecret;
    this.metaKey = metaKey;
    this.blobKey = blobKey;
    this.publicID = publicID;
    this.metadataToken = metadataToken;
    this.blobToken = blobToken;
    this.deletionToken = deletionToken;
  }

  static async generateRandom(): Promise<KeySet> {
    const shareSecret = crypto.getRandomValues(new Uint8Array(32));
    const deletionToken = crypto.getRandomValues(new Uint8Array(32));
    const baseKeys = deriveBaseKeys(shareSecret);
    const blobKeys = deriveBlobKeys(shareSecret);
    return new KeySet(
      shareSecret,
      baseKeys.metaKey,
      blobKeys.blobKey,
      baseKeys.publicID,
      baseKeys.metadataToken,
      blobKeys.blobToken,
      deletionToken,
    );
  }

  /**
   * Rebuilds the key set behind a link. With a password, the blob key and token are derived
   * from the password and the secret together, as they were when the secret was made with
   * one: `kdf` is the `password_kdf` of the secret's metadata, or CURRENT_PASSWORD_KDF for a
   * new secret. An empty password is none.
   */
  static fromShareSecret(encoded: string): Promise<KeySet>;
  static fromShareSecret(encoded: string, password: string, kdf: PasswordKdf): Promise<KeySet>;
  static async fromShareSecret(
    encoded: string,
    password?: string,
    kdf?: PasswordKdf,
  ): Promise<KeySet> {
    const shareSecretBytes = decodeOrUndefined(encoded);
    if (shareSecretBytes?.length !== SHARE_SECRET_LENGTH) {
      throw new Error("invalid share secret");
    }
    const baseKeys = deriveBaseKeys(shareSecretBytes);
    const blobMaterial = password
      ? await derivePasswordMaterial(shareSecretBytes, password, kdf)
      : shareSecretBytes;
    const blobKeys = deriveBlobKeys(blobMaterial);
    const deletionToken = new Uint8Array(0);
    return new KeySet(
      shareSecretBytes,
      baseKeys.metaKey,
      blobKeys.blobKey,
      baseKeys.publicID,
      baseKeys.metadataToken,
      blobKeys.blobToken,
      deletionToken,
    );
  }

  /**
   * Encrypt a metadata object into the envelope format: v2$base64url(nonce)$base64url(ciphertext).
   * The JSON is padded with spaces, so that the envelope's length says nothing about
   * what it holds, and the version is the same with a password and without one (FORMAT.md
   * section 4). Version 2 stands for the current derivation for a password without naming
   * it, so metadata that names another is refused.
   */
  async encryptMeta(meta: SecretMetaInput): Promise<string> {
    const kdf = meta.password_protected ? CURRENT_PASSWORD_KDF : undefined;
    if (meta.password_kdf !== undefined && meta.password_kdf !== kdf) {
      throw new Error("metadata names a password derivation that is not written");
    }
    const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LENGTH));
    // Version 2 has no field for the derivation.
    const json = new TextEncoder().encode(
      JSON.stringify({ type: meta.type, password_protected: meta.password_protected }),
    );
    const plaintext = new Uint8Array(metaPaddedLength(json.length)).fill(0x20);
    plaintext.set(json, 0);
    const aad = metaAad(this.publicID, WRITTEN_VERSION);
    const cipher = xchacha20poly1305(this.metaKey, nonce, aad);
    const ciphertext = cipher.encrypt(plaintext);

    return `${WRITTEN_VERSION}$${base64UrlEncode(nonce)}$${base64UrlEncode(ciphertext)}`;
  }

  /**
   * Decrypt an envelope string back to a metadata object, one of version 2 included. The
   * metadata of a secret with a password says how the password is derived, whatever the
   * envelope's version; a derivation this package does not know is an UnknownPasswordKdfError.
   * JSON allows white space after a value, so the padding needs no handling, and an envelope
   * from before it opens alike.
   */
  async decryptMeta(envelope: string): Promise<SecretMeta> {
    const parts = envelope.split("$");
    if (parts.length !== 3) {
      throw new Error("invalid metadata envelope format");
    }

    const version = parts[0];
    const nonce = decodeOrUndefined(parts[1]);
    const ciphertext = decodeOrUndefined(parts[2]);

    if (
      (version !== ENVELOPE_VERSION && version !== OLD_ENVELOPE_VERSION) ||
      nonce?.length !== NONCE_LENGTH ||
      !ciphertext
    ) {
      throw new Error("invalid metadata envelope format");
    }

    const aad = metaAad(this.publicID, version);
    const cipher = xchacha20poly1305(this.metaKey, nonce, aad);
    const plaintext = cipher.decrypt(ciphertext);

    return parseMeta(version, plaintext);
  }

  /**
   * Seals chunk `index` of a bundle. The nonce is not stored: it is the bundle's prefix, the
   * index in seven bytes and the last flag, so a chunk opens only in its own place and the
   * last one only as the last (FORMAT.md section 5).
   */
  encryptBundleChunk(
    prefix: Uint8Array,
    index: number,
    last: boolean,
    plaintext: Uint8Array,
  ): Uint8Array {
    const nonce = bundleChunkNonce(prefix, index, last);
    return xchacha20poly1305(this.blobKey, nonce, this.streamAad()).encrypt(plaintext);
  }

  /** Opens a chunk sealed by encryptBundleChunk for the same place. */
  decryptBundleChunk(
    prefix: Uint8Array,
    index: number,
    last: boolean,
    chunk: Uint8Array,
  ): Uint8Array {
    const nonce = bundleChunkNonce(prefix, index, last);
    if (chunk.length < BUNDLE_CHUNK_OVERHEAD_BYTES) {
      throw new Error("invalid bundle chunk");
    }
    return xchacha20poly1305(this.blobKey, nonce, this.streamAad()).decrypt(chunk);
  }

  private streamAad(): Uint8Array {
    return bundleAad(this.publicID, STREAM_AAD_SUFFIX);
  }

  getEncoded(): EncodedKeySet {
    return {
      shareSecret: base64UrlEncode(this.shareSecret),
      publicID: base64UrlEncode(this.publicID),
      metadataToken: base64UrlEncode(this.metadataToken),
      blobToken: base64UrlEncode(this.blobToken),
      deletionToken: base64UrlEncode(this.deletionToken),
    };
  }
}

/**
 * The nonce of a bundle chunk: prefix (16 bytes) | index (7 bytes, big-endian) | last (1 byte).
 */
export function bundleChunkNonce(prefix: Uint8Array, index: number, last: boolean): Uint8Array {
  if (prefix.length !== BUNDLE_PREFIX_LENGTH) {
    throw new Error("bundle prefix must be 16 bytes");
  }
  if (!Number.isSafeInteger(index) || index < 0) {
    throw new Error("chunk index out of range");
  }
  const nonce = new Uint8Array(NONCE_LENGTH);
  nonce.set(prefix, 0);
  let rest = index;
  for (let i = NONCE_LENGTH - 2; i >= BUNDLE_PREFIX_LENGTH; i--) {
    nonce[i] = rest % 256;
    rest = Math.floor(rest / 256);
  }
  nonce[NONCE_LENGTH - 1] = last ? 1 : 0;
  return nonce;
}

/**
 * How long the envelope's plaintext is for JSON of n bytes: max(512, padme(n)), but no
 * more than 6,101 bytes, and JSON longer than that is not padded.
 */
function metaPaddedLength(n: number): number {
  if (n > META_MAX_PADDED) {
    return n;
  }
  return Math.min(META_MAX_PADDED, Math.max(META_MIN_PADDED, padme(n)));
}

function bundleAad(publicID: Uint8Array, suffix: Uint8Array): Uint8Array {
  const prefix = buildAad(publicID, "bundle");
  const aad = new Uint8Array(prefix.length + 1 + suffix.length);
  aad.set(prefix, 0);
  aad[prefix.length] = 0;
  aad.set(suffix, prefix.length + 1);
  return aad;
}

const encoder = new TextEncoder();

function deriveBaseKeys(keyBytes: Uint8Array): {
  metaKey: Uint8Array;
  publicID: Uint8Array;
  metadataToken: Uint8Array;
} {
  const metaKey = hkdf(sha512, keyBytes, undefined, label("meta_key"), 32);
  const publicID = hkdf(sha512, keyBytes, undefined, label("public_id"), 16);
  const metadataToken = hkdf(sha512, keyBytes, undefined, label("metadata_token"), 32);
  return { metaKey, publicID, metadataToken };
}

function deriveBlobKeys(keyBytes: Uint8Array): {
  blobKey: Uint8Array;
  blobToken: Uint8Array;
} {
  const blobKey = hkdf(sha512, keyBytes, undefined, label("blob_key"), 32);
  const blobToken = hkdf(sha512, keyBytes, undefined, label("blob_token"), 32);
  return { blobKey, blobToken };
}

/**
 * scrypt, yielding to the browser every few milliseconds so the page keeps
 * rendering (spinners, input) while the key is derived. The output is the
 * same as the synchronous function's. The cost comes from SCRYPT_N and from
 * nowhere else; a name that is not in it, or none, is refused before anything
 * is computed.
 */
async function derivePasswordMaterial(
  shareSecret: Uint8Array,
  password: string,
  kdf: PasswordKdf | undefined,
): Promise<Uint8Array> {
  const N = SCRYPT_N.get(kdf ?? "");
  if (N === undefined) {
    throw new UnknownPasswordKdfError();
  }
  return scryptAsync(new TextEncoder().encode(password), passwordSalt(shareSecret), {
    N,
    r: 8,
    p: 1,
    dkLen: 32,
  });
}

function passwordSalt(shareSecret: Uint8Array): Uint8Array {
  return hkdf(sha512, shareSecret, undefined, label("password_salt"), 32);
}

function label(name: string): Uint8Array {
  return encoder.encode(`${DERIVATION_PREFIX}:${name}`);
}

/** The bytes of canonical base64url, or undefined for anything else. */
function decodeOrUndefined(encoded: string): Uint8Array | undefined {
  try {
    return base64UrlDecode(encoded);
  } catch {
    return undefined;
  }
}

/**
 * Reads the envelope's JSON as FORMAT.md section 4 says: UTF-8 without a byte order mark,
 * an object with a type of "text" or "bundle", a boolean password_protected and, in version
 * 3, a password_kdf exactly when there is a password; other fields ignored. A plain
 * TextDecoder would replace invalid UTF-8 and drop a BOM.
 */
function parseMeta(version: string, plaintext: Uint8Array): SecretMeta {
  let fields: unknown;
  try {
    fields = JSON.parse(
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(plaintext),
    );
  } catch {
    throw new Error("invalid metadata envelope");
  }
  if (typeof fields !== "object" || fields === null || Array.isArray(fields)) {
    throw new Error("invalid metadata envelope");
  }
  const own = (key: string) =>
    Object.hasOwn(fields, key) ? (fields as Record<string, unknown>)[key] : undefined;
  const type = own("type");
  const passwordProtected = own("password_protected");
  if ((type !== "text" && type !== "bundle") || typeof passwordProtected !== "boolean") {
    throw new Error("invalid metadata envelope");
  }
  if (version === OLD_ENVELOPE_VERSION) {
    // It has one derivation and no field for it.
    return passwordProtected
      ? { type, password_protected: true, password_kdf: "scrypt-14" }
      : { type, password_protected: false };
  }
  if (!passwordProtected) {
    if (Object.hasOwn(fields, "password_kdf")) {
      throw new Error("invalid metadata envelope");
    }
    return { type, password_protected: false };
  }
  const kdf = own("password_kdf");
  if (typeof kdf !== "string") {
    throw new Error("invalid metadata envelope");
  }
  // Only a name the format defines passes: not "scrypt-14", which is this package's own.
  if (kdf !== "scrypt-17") {
    throw new UnknownPasswordKdfError();
  }
  return { type, password_protected: true, password_kdf: kdf };
}
