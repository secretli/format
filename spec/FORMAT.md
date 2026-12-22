# The Secretli format

This is the contract between everything that makes or opens a Secretli secret: the web app and the command-line client, which use the TypeScript (`ts/`) and Go (`keys`, `bundle`, `link`, `cpace`, `transfer`) implementations in this repository, and anything else that wants to interoperate. The server never sees plaintext or keys; it stores what this document calls ciphertext and token hashes, and nothing below depends on how it does that.

Two independent implementations exist on purpose. They are checked against each other by vectors (section 10), so a change to the format is a change to both implementations, both vector files and this document, in one commit.

## 1. Encodings and primitives

- **Bytes as text** are unpadded base64url (RFC 4648 §5, no `=`) everywhere: links, tokens, the metadata envelope. Readers accept only this canonical form: the 64 characters `A`–`Z`, `a`–`z`, `0`–`9`, `-` and `_`, no padding, no white space, and no bits set past the last byte.
- **Hashing**: SHA-256, lower-case hex, for upload parts; SHA-512 inside HKDF.
- **Key derivation**: HKDF-SHA512 (RFC 5869) with no salt, which the RFC defines as a salt of 64 zero bytes, and an info string.
- **Password derivation**: scrypt with N = 2^17, r = 8, p = 1, 32 bytes out. The metadata envelope names it, so that it can be raised again (section 4).
- **Encryption**: XChaCha20-Poly1305 with a 24-byte nonce and a 16-byte tag. Every message gets a fresh random nonce, stored in front of the ciphertext, except the chunks of a bundle, whose nonces count up from a random prefix (section 5).
- **Integers** are big-endian: a bundle's list length and chunk numbers, and a transferred link's length.
- **Handing over a link with a code** (section 11): CPace over ristretto255 with SHA-512, ML-KEM-768 (FIPS 203), HMAC-SHA512, and HKDF-SHA512 salted with the session id.

## 2. The share secret and what is derived from it

A secret begins with 32 random bytes, the **share secret**. It is all a recipient needs, and it travels in the link. Everything else is derived with HKDF-SHA512 and `info = "secretli:derivation:v1:" + name`:

| name | bytes | purpose |
|---|---|---|
| `public_id` | 16 | the id the server files the secret under (22 characters encoded) |
| `metadata_token` | 32 | the right to read the metadata envelope, which comes with whether a recipient has opened a reusable secret (43 characters) |
| `meta_key` | 32 | encrypts the metadata envelope |
| `blob_key` | 32 | encrypts the bundle |
| `blob_token` | 32 | the right to open a retrieval session, which reads the bundle (43 characters) |
| `password_salt` | 32 | the salt for the password derivation |

`public_id`, `metadata_token`, `meta_key` and `password_salt` are always derived from the share secret itself. `blob_key` and `blob_token` are derived from the **blob material**: the share secret when the secret has no password, otherwise what the derivation named in the metadata envelope (section 4) makes of the password: for `scrypt-17`, `scrypt(password as UTF-8, password_salt, N = 2^17, r = 8, p = 1, 32 bytes)`. So a reader opens the envelope before it does anything with a password.

Anyone with the link can read the metadata and learn that there is a password, but only the password holder can derive the token the server demands for the content, and the server cannot tell a wrong password from a wrong link. The server counts wrong blob tokens per secret and deletes the secret at the tenth; each refusal (403) says in `details.attempts_left` how many more it takes. That limits guessing through the server. Whoever has both the link and the server's hash of the blob token can test passwords without it, at the cost of one scrypt each, so a password protects only as well as it is strong.

The **deletion token** is 32 random bytes and is not derived from anything. It is the one thing the owner has and recipients do not.

The server stores SHA-256 hashes of the three tokens, never the tokens, and compares in constant time.

## 3. Links

```
https://<host>/s#<share secret>                      the link to hand out
https://<host>/s#<share secret>!<deletion token>      the owner link
```

Both parts are exactly 43 base64url characters. The fragment never reaches the server.

A reader drops spaces, tabs and line breaks around a link and accepts only text that matches this pattern as a whole:

```
^(https?)://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::([0-9]{1,5}))?/s#([A-Za-z0-9_-]{43})(?:!([A-Za-z0-9_-]{43}))?$
```

It refuses everything else: another scheme, or one in capitals, user info, percent-encoding, dot segments, another path, a query, another length, other characters. Beyond the pattern:

- A host in brackets must be an IPv6 address, and not an IPv4-mapped one (`::ffff:…`). A port is at most 65535.
- `http` is accepted only for a loopback host, for development: `localhost`, an address in 127.0.0.0/8 written as four decimal numbers without leading zeros, or the IPv6 loopback in any spelling. Anything else must be `https`.
- The link's **origin**, the server it belongs to, is the scheme, `://`, the host in lower case (an IPv6 address in its canonical form, RFC 5952) and `:` with the port as a number, left out when it is the scheme's default (443 for `https`, 80 for `http`).

`spec/vectors/links.json` lists links with what a reader must make of them (section 10).

## 4. The metadata envelope

`GET /api/v1/secrets/{public_id}/meta` returns `encrypted_meta`:

```
v3$<base64url(nonce)>$<base64url(ciphertext)>
```

The plaintext is JSON, for a note without a password and for files with one:

```json
{"type":"text","password_protected":false}
{"type":"bundle","password_protected":true,"password_kdf":"scrypt-17"}
```

sealed with `meta_key`, a random 24-byte nonce, and the AAD `public_id || "meta:v3"` (the 16 raw bytes followed by the seven ASCII characters). The AAD names the version, so an envelope that is relabelled as another version does not open. `type` is `text` for a note and `bundle` for files; either way the content is a bundle (section 5), a note being a bundle of one file named `secret.txt` with type `text/plain`. The names of the files are only in the bundle.

**The password derivation.** `password_kdf` is a string that names how the password becomes the blob material (section 2). It is there when `password_protected` is `true` and absent otherwise. One value is defined:

| `password_kdf` | derivation |
|---|---|
| `scrypt-17` | scrypt with N = 2^17, r = 8, p = 1, 32 bytes out |

The name stands for every parameter. A reader looks it up in a table of its own and never takes a parameter from an envelope: whoever makes a secret writes its envelope, and could otherwise have a reader spend any amount of memory.

Writers write version 3 for every secret, with a password or without one. The version stands outside the encryption, so an older one for secrets without a password would tell the server which secrets have one.

**Padding.** Without it, the envelope's length would tell the server whether a secret is a note or files and whether it has a password. Writers pad the JSON with spaces (`0x20`) after its closing brace to `max(512, padme(n))` bytes, `n` being the JSON's length and `padme` the rounding of section 6, but to no more than 6,101 bytes, the most the server's limit of 8,192 characters for an envelope allows; JSON longer than that is not padded. So every envelope is 740 characters long, with room for fields to come. JSON allows white space after a value, so readers parse a padded envelope like any other and must not reject trailing white space.

Readers accept only the versions `v3` and `v2` and a 24-byte nonce. They refuse a plaintext that is not UTF-8, a byte order mark included, and JSON that is not an object with a `type` of `text` or `bundle` and a `password_protected` of `true` or `false`. In version 3 they also refuse

- a `password_protected` of `true` without a `password_kdf`, or with one that is not a string;
- a `password_protected` of `false` with a `password_kdf`, whatever its value, `null` included;
- a `password_kdf` that is a string they don't know.

Other fields they ignore. They refuse before they ask for a password or try one: a wrong password costs one of the ten tries the server allows (section 2), so a derivation a reader doesn't know must never look like a wrong password. The last case they tell apart from the others, because it means that a newer version made the secret.

**Version 2** is `v2$<base64url(nonce)>$<base64url(ciphertext)>`, sealed with the AAD `public_id || "meta"`. It has no `password_kdf`, and readers ignore one like any field they don't know: its password derivation is always scrypt with N = 2^14, r = 8, p = 1, 32 bytes out. That derivation has no name, so a version 3 envelope cannot ask for it. Envelopes from before version 3 of the bundle also carry `bundle_name`, which readers ignore, and are not padded. Nothing writes version 2 any more. Readers read it for the transition, and will stop once no secret with such an envelope can exist (section 12).

## 5. The bundle

The blob the server stores is one bundle: a random prefix, then a single stream of plaintext (section 6) encrypted in chunks.

```
prefix (16 random bytes) | chunk 0 | chunk 1 | … | chunk n−1
```

The stream is cut into **pieces of 65,536 bytes (64 KiB)**; the last piece holds whatever remains and is never empty. Each piece is encrypted on its own:

```
chunk i = XChaCha20-Poly1305(blob_key, nonce_i, piece i, AAD)        piece length + 16 bytes
nonce_i = prefix (16 bytes) | i (7 bytes, big-endian) | last (1 byte)
AAD     = public_id || "bundle" || 0x00 || "stream:v3"
```

`last` is `0x01` for the last chunk and `0x00` for every other. `public_id` is its 16 raw bytes, followed by the ASCII text and the zero byte as written.

Nonces are not stored; they follow from the prefix and a chunk's position. So every chunk but the last is 65,552 bytes, chunk `i` starts at byte `16 + 65,552 × i`, and a stream of `P` bytes makes a bundle of `16 + P + 16 × ⌈P / 65,536⌉` bytes. A reader works out the chunks from the bundle's size alone: `n = ⌈(size − 16) / 65,552⌉`, and the last chunk is `size − 16 − 65,552 × (n − 1)` bytes, which must be more than 16. A bundle of 32 bytes or less is invalid.

What the nonce and the AAD guarantee:

- **The chunk number** makes a chunk open only in its own place. Chunks that are moved, swapped or duplicated fail.
- **The last flag** catches a bundle that was cut short or extended. The reader works out the chunks from the size the server reports; if what was stored is shorter or longer than what was written, the chunk the reader takes for the last one was not sealed as last, or the real last one is opened as one that is not, and opening it fails. Every chunk is authenticated on its own, so a reader that needs only chunks before that point still gets exactly what was written.
- **`public_id`** ties every chunk to this secret.
- **`"stream:v3"`** names the version, so that what another version sealed under the same key, such as a record of the retired version 2 (section 7), never opens as a chunk.

The prefix is drawn fresh for every bundle, even though `blob_key` belongs to one secret. A client that retried a failed upload with the same keys and changed content would otherwise encrypt different plaintext under the same nonces, which breaks XChaCha20-Poly1305.

## 6. The stream and the file list

The plaintext the chunks carry:

```
list length (4 bytes, big-endian) | file list (JSON, UTF-8) | file 0 | file 1 | … | padding
```

The file list names the files and their sizes, in the order their bytes follow:

```json
{"files":[{"name":"holiday.mov","type":"video/quicktime","size":9437184},{"name":"notes.txt","type":"text/plain","size":1204}]}
```

- `name` is the file's name as the sender had it. It is not unique and it is not trusted: a reader that saves files strips anything that could take the file out of the place it saves to.
- `type` is the MIME type, `application/octet-stream` when it is unknown. Readers use it only to label the file.
- `size` is the file's length in bytes.

A note is a bundle of one file named `secret.txt` with type `text/plain`; the envelope's `type` (section 4) tells a reader to show it as text.

Writers encode the list as compact JSON, without white space and with the keys in the order shown, and escape strings as ECMAScript's `JSON.stringify` does: `\"` and `\\`, `\b \f \n \r \t`, any other character below U+0020 as `\u00xx` with lower-case hex digits, and everything else, U+2028 and U+2029 included, as plain UTF-8. Names and types are Unicode text; a writer replaces whatever is not (a lone surrogate, each byte that is not part of UTF-8) with U+FFFD. An empty `type` is written as `application/octet-stream`. Readers accept any valid JSON: this rule only makes the two writers' bundles identical (section 10).

The files' bytes follow the list one after another, with nothing between them. File `k` starts at `4 + list length + the sizes of files 0 … k−1` and ends `size` bytes later; a file of size 0 takes no bytes. The list holds no offsets: positions come only from this sum.

Readers check the list before using it: its length is from 2 to 4,194,304 bytes (4 MiB); it is a JSON object whose `files` is an array of at least one file; every `name` is a non-empty string, every `type` a string and every `size` a number whose value is an integer from 0 to 2^53 − 1, however it is written (`1.0` and `1e3` are, as JavaScript's `JSON.parse` reads them; `"1"` is not); and `4 + list length + the sum of all sizes` is at most the length of the stream. Readers ignore fields they don't know, in the list and in each file, so that fields can be added without a new version.

**Padding.** Everything after the last file is padding. It is there because the server sees the bundle's size, which would otherwise give away a note's length to the byte. Writers make the stream `max(4096, padme(L))` bytes long, `L` being `4 + list length + the sum of the sizes`, and fill the rest with zero bytes: they are encrypted like everything else, so what they hold doesn't matter. `padme` is the Padmé rounding (Nikitin et al., "Reducing Metadata Leakage from Encrypted Files and Communication with PURBs", 2019): with `E = floor(log2 L)` and `S = floor(log2 E) + 1`, round `L` up to a multiple of `2^(E − S)`. That costs less than 6.25% above 4 KiB and less than 3.125% above 64 KiB, and never takes a stream past a power of two it was at or below. Readers accept a stream of any length that holds the list and the files, and never look at the padding.

Seen without the keys, a bundle is 16 random bytes followed by ciphertext. Its size, a Padmé step, is all it shows: nothing marks it as a Secretli bundle, and nothing tells where the list, a file or the padding begins.

## 7. Bundles of version 2

Version 2 was the bundle layout before version 3: files cut into records of 4 MiB, an encrypted manifest and a plaintext footer. Readers no longer read it since v0.5.0 of this repository; its specification is in the history of this document in git, up to v0.4.0. A reader that is given a version 2 bundle takes it for version 3, and it fails like any bundle that does not open: its size is not one of a prefix and chunks, or its first chunk does not decrypt. The section stays so that the ones after it keep their numbers, which code comments cite.

## 8. Reading

The server serves the bundle by byte range (`GET /api/v1/secrets/{public_id}/blob` with `Range: bytes=a-b`, both ends inclusive, at most 128 MiB per request) within a retrieval session. None of what follows changes the bytes; it is how round trips stay few, and how little the requests tell the server.

- **The list.** A bundle of at most 1 MiB is fetched whole in one request. Of a larger one, the reader fetches the first 1 MiB, which holds the list unless it is very long; if the list length says the list goes on, the reader fetches the chunks that hold the rest. Starting with a fixed amount keeps the server from learning the list's length, and with it roughly the number of files.
- **A file.** Its bytes lie in chunks `⌊start / 65,536⌋` to `⌊(start + size − 1) / 65,536⌋` (section 6). Readers fetch neighbouring chunks in one request, up to 16 MiB of plaintext, and when several files are wanted they fetch across gaps of less than 1 MiB rather than make another request. A reader may fetch only the files it is asked for; the others need not be read at all.

The server sees which chunks are read. Reading the whole bundle tells it nothing about the files. Reading only some of them tells it roughly where those lie and how big they are, to within the 64 KiB of a chunk, and less exactly when neighbouring files are fetched together across a gap.

## 9. Making a secret

The client derives everything and encrypts the metadata envelope. It plans the bundle: the list follows from the files' names, types and sizes, so the exact size, padding included, is known before a byte of content is read. It starts an upload session (`POST /api/v1/secrets/uploads`) with the public id, the three tokens, the envelope, the lifetime (`5m`, `10m`, `15m`, `1h`, `4h`, `12h`, `1d`, `3d`, `7d`), the one-time flag and the bundle size. It uploads the bundle in parts of exactly the size the server states (32 MiB), only the last part being shorter, each with its SHA-256, and completes the session. Parts are cut at these fixed offsets wherever chunks begin and end, so that their sizes say nothing beyond the bundle's size. Chunks are encrypted one at a time, so neither side ever holds the bundle whole.

The upload limit is 1 GiB of bundle. Planning needs no file contents, so clients check the planned size against it before anything is encrypted.

Writers read each file while they encrypt it and fail if it turns out shorter or longer than planned, so a file that changes during an upload never ships cut short.

## 10. Interop vectors

`spec/vectors/ts-vectors.json` is written by the TypeScript implementation and read by the Go tests; `go-vectors.json` is written by Go and read by the TypeScript tests. Both hold a list of cases:

```json
{
  "cases": [
    {
      "name": "files-password",
      "share_secret": "<base64url>",
      "password": "correct horse battery staple",
      "derived": { "public_id": "…", "metadata_token": "…", "blob_token": "…", "password_blob_token": "…" },
      "meta": { "type": "bundle", "password_protected": true, "password_kdf": "scrypt-17" },
      "encrypted_meta": "v3$…$…",
      "files": [
        { "name": "hello.txt", "type": "text/plain", "content_base64": "…" },
        { "name": "big.bin", "type": "application/octet-stream", "generated": { "seed": 7, "length": 4194305 } }
      ],
      "prefix": "<base64url, the bundle's 16-byte prefix>",
      "bundle_base64": "<the whole bundle, sealed with this case's blob keys>"
    }
  ]
}
```

Next to `cases`, each file holds `transfer`: handovers with a code (section 11) whose session id, both scalars, the ML-KEM key-generation seed and the encapsulation randomness are fixed, so that everything but the sealed link's nonce is reproducible. Bytes are lower-case hex:

```json
{
  "transfer": [
    {
      "name": "typed",
      "version": 2,
      "code": "  42 Zucch.YOYO ",
      "origin": "http://localhost:8080",
      "sid": "<32 bytes>",
      "sender_scalar": "<32 bytes, little-endian>",
      "receiver_scalar": "<32 bytes, little-endian>",
      "kem_seed": "<64 bytes, d || z of FIPS 203's ML-KEM.KeyGen_internal>",
      "kem_randomness": "<32 bytes, the m of ML-KEM.Encaps_internal>",
      "link": "http://localhost:8080/s#…",
      "word_list_sha256": "e298b97f…",
      "derived": {
        "password": "zucchini-yoyo", "channel_identifier": "…", "generator": "…",
        "sender_share": "…", "receiver_share": "…", "k": "…", "isk": "…",
        "ek": "<1184 bytes>", "ct": "<1088 bytes>", "ss": "<32 bytes>",
        "confirm_key": "…", "payload_key": "…", "confirmation": "…"
      },
      "sealed": "<the delivery leg>"
    }
  ]
}
```

A reader parses the code as typed, runs both sides with the given scalars, generates the key pair from `kem_seed`, encapsulates against it with `kem_randomness`, decapsulates `ct` again, expects every derived value, and opens `sealed` with its own `payload_key` to find `link`. `version` is the transfer's, and a reader refuses a case of another one. The fixed seed and randomness are for these vectors alone: in a transfer both are always drawn freshly, and Go offers encapsulation with given randomness only to tests (`crypto/mlkem/mlkemtest`).

`password` is empty for a secret without one, and `password_blob_token` then equals `blob_token`. `generated` content comes from xorshift32: with a 32-bit state `x` starting at `seed`, each byte is the low byte of `x` after `x ^= x << 13; x ^= x >> 17; x ^= x << 5` (unsigned 32-bit arithmetic). It lets the vectors cover multi-chunk files without storing megabytes of plaintext.

A reader opens the other side's bundle with the case's keys and expects the case's files. It then writes the files itself with the case's `prefix` and expects exactly the same bytes: with the prefix given and zeros as padding, nothing in a version 3 bundle is random, so both writers must produce it byte for byte. It also opens `encrypted_meta`, expects `meta`, derives the password's keys as the envelope says, and expects the plaintext to be the JSON followed by spaces up to the padded length (section 4): the same bytes it seals itself for `meta`, compact JSON with the keys in the order shown.

`spec/vectors/links.json` holds links and what a reader must make of each: its origin, share secret and deletion token, or a refusal. Both implementations' tests read it, so the two link readers accept and refuse exactly the same text (section 3).

`spec/vectors/envelopes.json` does the same for metadata envelopes, of version 2 and of version 3, all under one share secret (section 4). An accepted one comes with its `type` and `password_protected` and with the `blob_token` it leads to, for the file's `password` where there is one. A refused one says how: `does_not_open` for an envelope relabelled as another version, `unknown_password_kdf` for a derivation no reader knows, and `invalid` for everything else. `sealed_as` and `json` say what is inside: the version whose AAD the envelope was sealed with, and its plaintext without the padding.

Envelopes of version 2, and the bundles whose password was derived as version 2 does it, stay readable from frozen files that are never regenerated: `go-vectors-envelope-v2.json` and `ts-vectors-envelope-v2.json`, the two files as they were before version 3 of the envelope. They go when reading version 2 goes.

The committed files hold small cases. CI generates fresh vectors on both sides at every run, including files of 0, 1, 65,535, 65,536, 65,537 and 4 MiB + 3 bytes, a file list long enough to span two chunks, and a note, and checks that each side reads and reproduces the other's.

The two current files are regenerated with:

```bash
cd ts && WRITE_VECTORS=../spec/vectors pnpm vitest run test/vectors.test.ts
go test ./go/vectors -run TestWritesGoVectors -args -write-vectors=../../spec/vectors
```

## 11. Handing a link over with a code

A link can reach another device as a short code read aloud or typed, such as `7-acid-rocket`, instead of the link itself. The two devices run a password-authenticated key exchange through the server's relay with the code's words as the password, and next to it a post-quantum key encapsulation; the sender hands the link over only once the receiver has proved it typed the same words. The relay carries public values and the sealed link, which is always of one size; it never learns the words or the link.

The password-authenticated exchange is **CPace** as specified in draft-irtf-cfrg-cpace-21, over ristretto255 with SHA-512 (CPACE-RISTR255-SHA512), in the initiator-responder setting with the sender as initiator. Implementations must reproduce the test vectors of the draft's appendix B.3; both here do (`cpace/cpace_test.go`, `ts/test/cpace.test.ts`). The encapsulation is **ML-KEM-768** as specified in FIPS 203, unmodified and from a maintained library: `crypto/mlkem` of Go's standard library and `@noble/post-quantum`.

This is **version 2** of the transfer. Version 1 was CPace alone, under a channel identifier and key labels of its own; the two do not interoperate, and nothing here speaks version 1 any more.

### 11.1 The code

```
<nameplate>-<word>-<word>
```

The **nameplate**, 1 to 999, is handed out by the relay when the transfer opens and only says which transfer is meant; it is public. The two **words** are the secret. Each is drawn independently and uniformly from the EFF short word list 2.0 (1,296 words, by the Electronic Frontier Foundation, CC BY 3.0 US), with `yo-yo` written `yoyo` because a dash separates the parts of a code. The list in `transfer/words.go` and `ts/src/transferWords.ts` has, over its words in order joined by `\n` with no newline at the end, the SHA-256

```
e298b97fdd0dfeb65678c8aaf7cfb010c1831111a28f1b936abc191c5eb7d3af
```

Readers are lenient with typed codes: lower-case the input; split it on runs of white space, `.`, `-` and `_`; require exactly three parts, the first of one to three ASCII digits with a value from 1 to 999; and take each word as a word of the list or as a prefix of at least three letters of one. Every word of the list has its own first three letters, so such a prefix names at most one word. All of this happens on the device, before anything is sent, so a typo never uses up a transfer.

The relay lets a nameplate be claimed once, and a wrong code ends the transfer as a mismatch (section 11.3). Someone guessing therefore gets one try in 1,296² ≈ 1.7 million per transfer, within the transfer's ten minutes.

### 11.2 The exchange

The inputs to CPace:

| input | value |
|---|---|
| `PRS`, the password | UTF-8 of `word1 + "-" + word2`: the two words, never the nameplate |
| `CI`, the channel identifier | UTF-8 of `"secretli-transfer-v2 ristretto255+mlkem768 " + origin`, the origin as in links (`https://secretli.app`: scheme, host and any port, no trailing slash), so a run is bound to this protocol version, its two primitives and one server |
| `sid`, the session id | 32 random bytes the sender draws; `base64url(sid)` is also the transfer's id at the relay |
| `ADa`, `ADb` | `"sender"` and `"receiver"` |

CPace runs exactly as the draft has it; the encapsulation below is no part of its transcript. Following the draft:

- **Generator**: `g` is ristretto255's element derivation (the one-way map of RFC 9496, section 4.3.4) applied to `SHA-512(generator_string("CPaceRistretto255", PRS, CI, sid))`, where `generator_string` is `lv_cat(DSI, PRS, zero padding, CI, sid)` with as many zero bytes as fill the first 128-byte SHA-512 block, and `lv_cat` prefixes each part with its length, LEB128-encoded.
- **Shares**: each side draws a scalar `y` as 32 random bytes, read little-endian, with the top four bits of the last byte cleared (redrawing zero), and sends `Y = y·g` as its 32-byte encoding. The sender's share is `Ya`, the receiver's `Yb`.
- **Shared point**: `K = scalar_mult_vfy(y, X)` for the other side's share `X`: decode `X`, refusing anything that is not a canonical encoding, multiply, and refuse the neutral element. A refused share is a mismatch.
- **Session key**: `ISK = SHA-512(lv_cat("CPaceRistretto255_ISK", sid, K) || lv_cat(Ya, ADa) || lv_cat(Yb, ADb))`.

**The encapsulation.** The sender generates an ML-KEM-768 key pair for this transfer alone and sends the encapsulation key `ek` (1,184 bytes) along with `Ya`. The receiver checks `ek` as FIPS 203 requires of an encapsulation key (section 7.2: its length, and that decoding its coefficients and encoding them again gives the same bytes, so that each is below the modulus), encapsulates against it with fresh randomness, keeps ML-KEM's shared secret `ss` (32 bytes; the encapsulation's output, not the share secret of section 2) and sends the ciphertext `ct` (1,088 bytes) along with `Yb`. The sender checks the length of `ct` and decapsulates it to `ss`.

An `ek` or a `ct` of another length is a mismatch, like a refused share, and so is an `ek` that fails the check. A `ct` that was changed on the way needs no check of its own: decapsulating it yields another `ss` and no error (FIPS 203's implicit rejection), so the confirmation fails. The decapsulation key never leaves the sender, and is dropped when the transfer ends.

From `ISK || ss`, 64 bytes and 32, both of fixed length and so joined without a length prefix, with HKDF-SHA512 salted with `sid` (not the zero salt of section 1):

| value | derivation |
|---|---|
| `confirm_key` | `HKDF-SHA512(ISK \|\| ss, salt = sid, info = "secretli transfer v2 confirm", 32 bytes)` |
| `payload_key` | `HKDF-SHA512(ISK \|\| ss, salt = sid, info = "secretli transfer v2 payload", 32 bytes)` |
| `confirmation` | the first 32 bytes of `HMAC-SHA512(confirm_key, "receiver" \|\| Ya \|\| Yb \|\| ek \|\| ct)` |

Every part of the confirmation's message has a fixed length, so it needs no length prefixes either.

The link travels **sealed**: a 512-byte plaintext holding the length of the link's UTF-8 bytes as a two-byte big-endian integer, those bytes, and zeros to the end, so a link may be at most 510 bytes; sealed as `nonce (24 random bytes) || XChaCha20-Poly1305(payload_key, nonce, plaintext, AAD = sid || "payload")`. It is always 552 bytes, so the relay cannot tell a link from an owner link by its length. A reader refuses any other size, a ciphertext that does not open and a length above 510, all as a mismatch.

### 11.3 The legs

1. **Offer.** The sender draws `sid` and two words, computes `Ya`, generates the key pair, and opens a transfer with `base64url(sid)`, `base64url(Ya)` and `base64url(ek)`. The relay replies with a nameplate, and the sender shows the code.
2. **Answer.** The receiver parses the code, claims the nameplate, and gets `sid` (as the transfer id), `Ya` and `ek`. If `Ya` is refused or `ek` fails its check, it closes the transfer as a mismatch and answers nothing. Otherwise it computes `Yb` and `K`, encapsulates, derives `ISK` and the keys, and posts `Yb`, `ct` and `confirmation`.
3. **Delivery.** The sender computes `K` from `Yb`, decapsulates `ct`, derives the keys, and compares the confirmation in constant time. If `Yb` is refused, `ct` has the wrong length or the confirmation differs, it closes the transfer as a mismatch and delivers nothing. Otherwise it posts the sealed link, which ends the transfer, and the receiver opens it with `payload_key`. A receiver whose transfer is closed as a mismatch, or whose sealed link does not open, reports that the code did not match.

The sender learns from the confirmation that the receiver knows the words before anything secret leaves it; the receiver learns that the sender knew them when the link opens, since only a holder of the words can derive `payload_key`. Everything goes over the wire as unpadded base64url.

An implementation never falls back to version 1: an offer without `ek` and an answer without `ct` are a mismatch, whatever else they hold.

The relay is the server's (`/api/v1/transfers`: open, claim by nameplate, each leg written once and long-polled for, close with a reason of `cancelled` or `mismatch`; a transfer lives ten minutes). Its API is the server's contract and not part of this format; nothing above depends on how it stores or forwards the legs. Opening and claiming a transfer name the version; a client that names none, or another one, is told to update before the claim is spent.

### 11.4 What the two exchanges protect

- **Someone who records a transfer**, the relay or whoever breaks the TLS around it, holds `Ya`, `Yb`, `ek`, `ct`, the confirmation and the sealed link. To read the link later they must break both exchanges: ML-KEM-768 for `ss`, and discrete logarithms on ristretto255 for `ISK`, the latter along with a search through the 1.7 million codes. Breaking the curve alone, with a quantum computer or without one, does not even let them test a guessed code against the recording, because `confirm_key` and `payload_key` depend on `ss` too.
- **Someone who takes part**, by claiming the nameplate or by sitting between the two devices, still needs the words, with one try per transfer, or a break of the curve quick enough to use while the sender still waits. ML-KEM adds nothing against them: the encapsulation is not authenticated, so whoever sits in the middle can put their own `ek` in place of the sender's and know `ss`. How long the sender waits is the relay's to say: a transfer's ten minutes, which the relay itself, or whoever stands in for it toward the sender, need not keep.
- **That the other side knows the words** rests on CPace alone. The confirmation and the sealed link prove it exactly as far as CPace does.

## 12. Changing the format

Bump what changes: `v3` in the envelope and its AAD, the bundle's version (`stream:v3` in its AAD), the derivation prefix, the `v2` in the transfer's channel identifier and key labels. Ship the reader first: a release that reads the new form and still writes the old one, then, once every client has it, one that writes the new form. Keep reading the old form for as long as old secrets can exist: seven days, the longest lifetime, after the last writer stopped making it. A transfer lives ten minutes and both sides must speak the same version, so it has no old form to keep reading: the relay tells an outdated client to update (section 11.3). What readers ignore needs no bump: an unknown field in the file list, or the spaces after the envelope's JSON. Nor does a stronger password derivation, which readers refuse by name when they don't know it: it is another value of `password_kdf` (section 4). Change both implementations and both vector files, and update this document, in the same change.
