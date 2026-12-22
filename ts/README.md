# @secretli/format

The encrypted format behind [Secretli](https://secretli.app), in TypeScript: deriving keys and tokens from a share secret, the padded metadata envelope, the bundle (one stream sealed in 64 KiB chunks), share links, and handing a link to another device with a short code.

The package is pure. It talks to no server and keeps no state; encryption and decryption happen wherever the key is. Its only dependencies are [`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers), [`@noble/curves`](https://github.com/paulmillr/noble-curves), [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) and [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum).

A Go implementation of the same format lives in the same repository, and the two are held to each other by vectors that each side encrypts and the other must decrypt. The specification both follow is [FORMAT.md](https://github.com/secretli/format/blob/main/spec/FORMAT.md).

## Install

The package is not on a registry. Each [release](https://github.com/secretli/format/releases) carries it as an archive; depend on the archive's URL:

```bash
pnpm add https://github.com/secretli/format/releases/download/v0.9.0/secretli-format-0.9.0.tgz
```

It ships as ES modules with type declarations, for browsers and Node 20.19 or later.

## Use

```ts
import {
  CURRENT_PASSWORD_KDF,
  KeySet,
  cutIntoParts,
  encryptStream,
  openBundle,
  planStream,
} from "@secretli/format";

// Making a secret: fresh keys, the blob keys optionally derived with a password.
const keys = await KeySet.generateRandom();
const { shareSecret } = keys.getEncoded();
const blobKeys = await KeySet.fromShareSecret(shareSecret, "a password", CURRENT_PASSWORD_KDF);
const envelope = await keys.encryptMeta({ type: "bundle", password_protected: true });

// The plan needs only names, types and sizes: its totalSize is the exact size of the bundle,
// padding included, to check against the upload limit and declare to the server.
const files = [new File(["notes"], "notes.txt", { type: "text/plain" })];
const plan = planStream(files);
for await (const part of cutIntoParts(encryptStream(plan, files, blobKeys), 32 * 1024 * 1024)) {
  // … upload the part at its offset …
}

// Opening one: the share secret from the link, the envelope, the password if there is one,
// derived as the envelope says, and byte ranges of the bundle.
const base = await KeySet.fromShareSecret(shareSecret);
const meta = await base.decryptMeta(envelope);
const readKeys = meta.password_protected
  ? await KeySet.fromShareSecret(shareSecret, "a password", meta.password_kdf)
  : base;
const opened = await openBundle(fetchRange, readKeys, size);
for (const file of opened.files) console.log(file.index, file.name, file.type, file.size);
const decrypted = await opened.decryptFiles([0, 2], {
  onProgress: ({ decryptedBytes, totalBytes }) => console.log(decryptedBytes, totalBytes),
});
```

The metadata of a secret with a password says how the password is derived, and `fromShareSecret` takes no password without it. `decryptMeta` throws `UnknownPasswordKdfError` for a derivation this version doesn't know: a newer one made the secret, and trying a password would only use up one of the server's ten tries. The derivation of version 3 is scrypt with 128 MiB of memory and takes a good part of a second or more. It gives way to the page every few milliseconds, so it can run on the main thread, and it works the same in a Web Worker. For now this version still writes envelopes of version 2, whose derivation (`CURRENT_PASSWORD_KDF`) takes 16 MiB and a fraction of that time; it reads version 3 already, so that every client can before one writes it.

`encryptStream` yields the 16-byte prefix and then one sealed 64 KiB chunk after another, reading each file in 4 MiB slices; `cutIntoParts` turns that into parts of exactly the upload part size, the last one shorter. `plannedBundleSize(files)` is the plan's size alone. `createStreamBundle` builds a whole bundle in memory, which suits tests and small secrets.

A pasted or scanned link is read with `readShareLink`, which takes it apart into origin, share secret and deletion token exactly as FORMAT.md section 3 says and refuses anything else, the same as the Go reader; `parseShareLink(text, origin)` also checks that it belongs to this app's origin.

`openBundle` fetches a small bundle in one request, and of a larger one only what it needs: the first MiB with the file list, then the chunks of the files asked for, neighbouring ones in one request. `decryptFiles` returns one `Blob` per file, extended as chunks arrive, so a download of a gigabyte never sits in the JavaScript heap. Since 0.5.0 it reads bundle version 3 only; a bundle of version 2 fails to open like a damaged one. Uploading and retrieval sessions belong to the Secretli server's API, not to this package.

A link goes to another device with a code such as `7-acid-rocket`:

```ts
import { createOffer, formatCode, parseCode, randomWords, receiveLink, sendLink } from "@secretli/format";

// Sending: the words and a session id, the offer to open the transfer with, then the link.
const words = randomWords();
const sid = crypto.getRandomValues(new Uint8Array(32));
const party = { words, sid, origin: "https://secretli.app" };
const offer = createOffer(party);
// … open the transfer at the relay with sid, offer.share and offer.encapsulationKey, get a nameplate …
console.log(formatCode(nameplate, words));
await sendLink(senderRelay, party, offer, link);

// Receiving: parse the typed code, claim the nameplate, get the sid and the
// offer: the sender's share and its encapsulation key.
const code = parseCode("7 acid rocket");
if (code.ok) {
  await receiveLink(receiverRelay, { words: code.words, sid, origin }, offerShare, encapsulationKey);
}
```

`senderRelay` and `receiverRelay` implement `SenderRelay` and `ReceiverRelay` over the server's transfer API. A wrong code on either side ends in `CodeMismatchError`, and nothing is delivered. The keys come from CPace, which proves the words, and from ML-KEM-768 next to it, so that a recorded transfer stays closed even if the curve is broken one day.

## License

MIT. The code word list is the [EFF short word list 2.0](https://www.eff.org/dice) by the Electronic Frontier Foundation, licensed [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).
