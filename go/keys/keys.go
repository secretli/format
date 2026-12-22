// Package keys derives every key and token of a secret from its share secret
// and seals and opens the ciphertext the format has: the metadata envelope
// and the chunks of a bundle. It mirrors ts/src/encryption.ts byte for byte; the vectors test in the parent
// directory checks the two implementations against each other.
package keys

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"

	"github.com/secretli/format/go/internal/padme"
)

const (
	// ShareSecretLength is the size of the random secret behind a link.
	ShareSecretLength = 32
	// TokenLength is the size of the deletion token, the one token that is
	// random rather than derived.
	TokenLength = 32
	// NonceLength is the XChaCha20-Poly1305 nonce: stored in the metadata
	// envelope, and made of the prefix, index and last flag for a chunk.
	NonceLength = chacha20poly1305.NonceSizeX
	// ChunkPrefixLength is the random prefix in front of a bundle, which every
	// chunk's nonce begins with.
	ChunkPrefixLength = 16
	// ChunkOverhead is what a bundle chunk adds to its plaintext: the
	// Poly1305 tag. The nonce is not stored.
	ChunkOverhead = chacha20poly1305.Overhead
	// MaxChunkIndex is the highest chunk number seven bytes of the nonce hold.
	MaxChunkIndex = 1<<56 - 1

	// metaMinPadded and metaMaxPadded bound the envelope's padded plaintext:
	// 512 bytes at least, and no more than the server's 8,192 characters for
	// an envelope allow (FORMAT.md section 4).
	metaMinPadded = 512
	metaMaxPadded = 6101

	// The versions of the envelope DecryptMeta reads (FORMAT.md section 4).
	envelopeVersion    = "v3"
	oldEnvelopeVersion = "v2"
	// writtenVersion is what EncryptMeta writes: still version 2, until every
	// client reads version 3 (FORMAT.md section 4).
	writtenVersion = oldEnvelopeVersion

	streamAADSuffix  = "stream:v3"
	derivationPrefix = "secretli:derivation:v1"
	publicIDLength   = 16
)

// PasswordKDF names the derivation that turns a password into the material of
// the blob keys. DecryptMeta says which one a secret was made with, and
// FromShareSecret needs to be told: with another one, the right password
// derives the wrong token. A name stands for fixed parameters that only this
// package knows; nothing read from an envelope ever sets a cost.
type PasswordKDF string

const (
	// PasswordKDFScrypt14 is scrypt with N = 2^14, r = 8, p = 1: the
	// derivation of every version 2 envelope. The format has no name for it,
	// so a version 3 envelope that says "scrypt-14" is refused like any
	// unknown one.
	PasswordKDFScrypt14 PasswordKDF = "scrypt-14"
	// PasswordKDFScrypt17 is scrypt with N = 2^17, r = 8, p = 1, which takes
	// 128 MiB of memory.
	PasswordKDFScrypt17 PasswordKDF = "scrypt-17"
	// CurrentPasswordKDF is the one new secrets are made with. It becomes
	// PasswordKDFScrypt17 when writers move to version 3 of the envelope.
	CurrentPasswordKDF = PasswordKDFScrypt14
)

var (
	// ErrInvalidShareSecret is a share secret that is not 32 base64url bytes.
	ErrInvalidShareSecret = errors.New("invalid share secret")
	// ErrInvalidToken is a token that is not 32 base64url bytes.
	ErrInvalidToken = errors.New("invalid token")
	// ErrInvalidEnvelope is a metadata envelope that is not
	// version$nonce$ciphertext of a version this package reads, or whose
	// content is not what FORMAT.md section 4 says.
	ErrInvalidEnvelope = errors.New("invalid metadata envelope")
	// ErrUnknownPasswordKDF is a password derivation this package does not
	// know. From DecryptMeta it means that a newer version made the secret:
	// no password can be tried here, and trying one would only use up one of
	// the few the server allows.
	ErrUnknownPasswordKDF = errors.New("unknown password derivation")
	// ErrDecrypt is a ciphertext that does not open with these keys: a wrong
	// password, a wrong link, or a modified byte.
	ErrDecrypt = errors.New("decryption failed")
)

// Meta is the small envelope stored next to the blob, encrypted with the
// metadata key so that anyone holding the link can read it without opening
// the secret. The files' names are only in the bundle; old envelopes also
// carry bundle_name, which readers ignore.
type Meta struct {
	// Type is "text" or "bundle".
	Type              string `json:"type"`
	PasswordProtected bool   `json:"password_protected"`
	// PasswordKDF is how the password is derived, to hand to FromShareSecret;
	// empty without a password. A writer may leave it empty in any case:
	// EncryptMeta writes the current one.
	PasswordKDF PasswordKDF `json:"password_kdf,omitzero"`
}

// Encoded is a key set as it appears in links and API calls: unpadded base64url.
type Encoded struct {
	ShareSecret   string
	PublicID      string
	MetadataToken string
	BlobToken     string
	// DeletionToken is empty for a key set made from a recipient's link.
	DeletionToken string
}

// KeySet holds everything derived from a share secret. The blob key and blob
// token come from the share secret alone, or from it and a password.
type KeySet struct {
	shareSecret   []byte
	metaKey       []byte
	blobKey       []byte
	publicID      []byte
	metadataToken []byte
	blobToken     []byte
	deletionToken []byte
}

// Generate draws a fresh share secret and deletion token, for a new secret.
// A password is applied with WithPassword.
func Generate() (*KeySet, error) {
	secret := make([]byte, ShareSecretLength)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("draw share secret: %w", err)
	}
	deletion := make([]byte, TokenLength)
	if _, err := rand.Read(deletion); err != nil {
		return nil, fmt.Errorf("draw deletion token: %w", err)
	}
	return build(secret, secret, deletion)
}

// FromShareSecret rebuilds the key set behind a link. With a password, the
// blob key and token are derived from the password and the secret together,
// as they were when the secret was made with one: kdf is the PasswordKDF of
// the secret's Meta. Both are empty for a secret without a password, and for
// reading the envelope, which needs neither.
func FromShareSecret(encoded, password string, kdf PasswordKDF) (*KeySet, error) {
	secret, err := decodeExact(encoded, ShareSecretLength)
	if err != nil {
		return nil, ErrInvalidShareSecret
	}
	material := secret
	if password != "" {
		if material, err = passwordMaterial(secret, password, kdf); err != nil {
			return nil, err
		}
	}
	return build(secret, material, nil)
}

// WithPassword returns the same secret with its blob keys derived from the
// password as well. A sender applies one with CurrentPasswordKDF, a reader
// with the PasswordKDF of the secret's Meta. An empty password is none.
func (k *KeySet) WithPassword(password string, kdf PasswordKDF) (*KeySet, error) {
	if password == "" {
		return k, nil
	}
	material, err := passwordMaterial(k.shareSecret, password, kdf)
	if err != nil {
		return nil, err
	}
	return build(k.shareSecret, material, k.deletionToken)
}

// WithDeletionToken attaches the owner link's deletion token.
func (k *KeySet) WithDeletionToken(encoded string) (*KeySet, error) {
	token, err := decodeExact(encoded, TokenLength)
	if err != nil {
		return nil, ErrInvalidToken
	}
	copied := *k
	copied.deletionToken = token
	return &copied, nil
}

// Encoded returns the key set as links and API calls carry it.
func (k *KeySet) Encoded() Encoded {
	return Encoded{
		ShareSecret:   encode(k.shareSecret),
		PublicID:      encode(k.publicID),
		MetadataToken: encode(k.metadataToken),
		BlobToken:     encode(k.blobToken),
		DeletionToken: encode(k.deletionToken),
	}
}

// HasDeletionToken reports whether this key set came from an owner link.
func (k *KeySet) HasDeletionToken() bool {
	return len(k.deletionToken) > 0
}

// EncryptMeta seals the envelope: v2$base64url(nonce)$base64url(ciphertext).
// The JSON is padded with spaces, so that the envelope's length says nothing
// about what it holds, and the version is the same with a password and
// without one (FORMAT.md section 4). Version 2 stands for the current
// derivation for a password without naming it, so a meta that names another
// is refused.
func (k *KeySet) EncryptMeta(meta Meta) (string, error) {
	var kdf PasswordKDF
	if meta.PasswordProtected {
		kdf = CurrentPasswordKDF
	}
	if meta.PasswordKDF != "" && meta.PasswordKDF != kdf {
		return "", errors.New("metadata names a password derivation that is not written")
	}
	meta.PasswordKDF = "" // version 2 has no field for it
	encoded, err := json.Marshal(meta)
	if err != nil {
		return "", fmt.Errorf("encode metadata: %w", err)
	}
	plaintext := make([]byte, metaPaddedLength(len(encoded)))
	copy(plaintext, encoded)
	for i := len(encoded); i < len(plaintext); i++ {
		plaintext[i] = ' '
	}
	nonce, err := newNonce()
	if err != nil {
		return "", err
	}
	aead, err := chacha20poly1305.NewX(k.metaKey)
	if err != nil {
		return "", fmt.Errorf("metadata cipher: %w", err)
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, k.metaAAD(writtenVersion))
	return writtenVersion + "$" + encode(nonce) + "$" + encode(ciphertext), nil
}

// DecryptMeta opens an envelope of version 2 or 3. The
// Meta of a secret with a password says how the password is derived, whatever
// the envelope's version; a derivation this package does not know is
// ErrUnknownPasswordKDF. JSON allows white space after a value, so the padding
// needs no handling, and an envelope from before it was padded opens all the
// same.
func (k *KeySet) DecryptMeta(envelope string) (Meta, error) {
	parts := strings.Split(envelope, "$")
	if len(parts) != 3 || (parts[0] != envelopeVersion && parts[0] != oldEnvelopeVersion) {
		return Meta{}, ErrInvalidEnvelope
	}
	nonce, err := decodeExact(parts[1], NonceLength)
	if err != nil {
		return Meta{}, ErrInvalidEnvelope
	}
	ciphertext, err := decodeBase64URL(parts[2])
	if err != nil {
		return Meta{}, ErrInvalidEnvelope
	}
	aead, err := chacha20poly1305.NewX(k.metaKey)
	if err != nil {
		return Meta{}, fmt.Errorf("metadata cipher: %w", err)
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, k.metaAAD(parts[0]))
	if err != nil {
		return Meta{}, ErrDecrypt
	}
	return parseMeta(parts[0], plaintext)
}

// readMeta is the envelope as a JavaScript reader sees it: names matched
// exactly, unknown fields ignored, a repeated name taking its last value. A
// field that is missing or null stays nil, so that only a value of the right
// type passes. password_kdf is kept as it is written: without a password even
// a null is one too many.
type readMeta struct {
	Type              *string        `json:"type"`
	PasswordProtected *bool          `json:"password_protected"`
	PasswordKDF       jsontext.Value `json:"password_kdf"`
}

// parseMeta reads the envelope's JSON as FORMAT.md section 4 says: UTF-8,
// an object with a type of "text" or "bundle", a boolean password_protected
// and, in version 3, a password_kdf exactly when there is a password; other
// fields ignored. The UTF-8 check comes first, as in a fatal TextDecoder;
// JSON.parse then takes escaped lone surrogates, hence AllowInvalidUTF8.
func parseMeta(version string, plaintext []byte) (Meta, error) {
	if !utf8.Valid(plaintext) {
		return Meta{}, ErrInvalidEnvelope
	}
	var fields readMeta
	err := json.Unmarshal(plaintext, &fields,
		jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	if err != nil || fields.Type == nil || fields.PasswordProtected == nil ||
		(*fields.Type != "text" && *fields.Type != "bundle") {
		return Meta{}, ErrInvalidEnvelope
	}
	meta := Meta{Type: *fields.Type, PasswordProtected: *fields.PasswordProtected}
	if meta.PasswordKDF, err = readPasswordKDF(version, meta.PasswordProtected, fields.PasswordKDF); err != nil {
		return Meta{}, err
	}
	return meta, nil
}

// readPasswordKDF is the derivation an envelope asks for. Version 2 has one
// and no field for it. Version 3 names it, and only a name the format defines
// passes: not PasswordKDFScrypt14, which is this package's own.
func readPasswordKDF(version string, passwordProtected bool, value jsontext.Value) (PasswordKDF, error) {
	switch {
	case version == oldEnvelopeVersion && passwordProtected:
		return PasswordKDFScrypt14, nil
	case version == oldEnvelopeVersion:
		return "", nil
	case !passwordProtected && value == nil:
		return "", nil
	case !passwordProtected || value.Kind() != jsontext.KindString:
		return "", ErrInvalidEnvelope
	}
	var name string
	if err := json.Unmarshal(value, &name, jsontext.AllowInvalidUTF8(true)); err != nil {
		return "", ErrInvalidEnvelope
	}
	if PasswordKDF(name) != PasswordKDFScrypt17 {
		return "", ErrUnknownPasswordKDF
	}
	return PasswordKDFScrypt17, nil
}

// metaPaddedLength is how long the envelope's plaintext is for JSON of n
// bytes: max(512, padme(n)), but no more than 6,101 bytes, and JSON longer
// than that is not padded.
func metaPaddedLength(n int) int {
	if n > metaMaxPadded {
		return n
	}
	return min(metaMaxPadded, max(metaMinPadded, int(padme.Padme(int64(n)))))
}

// EncryptChunk seals chunk index of a bundle. The nonce is not stored: it is
// the bundle's prefix, the index in seven bytes and the last flag, so a chunk
// opens only in its own place and the last one only as the last (FORMAT.md
// section 5). The ciphertext is ChunkOverhead bytes longer than plaintext.
func (k *KeySet) EncryptChunk(prefix []byte, index int64, last bool, plaintext []byte) ([]byte, error) {
	nonce, err := chunkNonce(prefix, index, last)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(k.blobKey)
	if err != nil {
		return nil, fmt.Errorf("chunk cipher: %w", err)
	}
	return aead.Seal(make([]byte, 0, len(plaintext)+aead.Overhead()), nonce, plaintext, k.streamAAD()), nil
}

// DecryptChunk opens a chunk made by EncryptChunk for the same place.
func (k *KeySet) DecryptChunk(prefix []byte, index int64, last bool, chunk []byte) ([]byte, error) {
	nonce, err := chunkNonce(prefix, index, last)
	if err != nil {
		return nil, err
	}
	if len(chunk) < ChunkOverhead {
		return nil, ErrDecrypt
	}
	aead, err := chacha20poly1305.NewX(k.blobKey)
	if err != nil {
		return nil, fmt.Errorf("chunk cipher: %w", err)
	}
	plaintext, err := aead.Open(make([]byte, 0, len(chunk)-aead.Overhead()), nonce, chunk, k.streamAAD())
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// chunkNonce is prefix (16 bytes) | index (7 bytes, big-endian) | last (1 byte).
func chunkNonce(prefix []byte, index int64, last bool) ([]byte, error) {
	if len(prefix) != ChunkPrefixLength {
		return nil, errors.New("bundle prefix must be 16 bytes")
	}
	if index < 0 || index > MaxChunkIndex {
		return nil, errors.New("chunk index out of range")
	}
	nonce := make([]byte, NonceLength)
	copy(nonce, prefix)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(index))
	copy(nonce[ChunkPrefixLength:], counter[1:])
	if last {
		nonce[NonceLength-1] = 1
	}
	return nonce, nil
}

// metaAAD is public_id || "meta:v3", so that an envelope opens only as the
// version it was sealed as. Version 2 has public_id || "meta".
func (k *KeySet) metaAAD(version string) []byte {
	aad := append(append([]byte{}, k.publicID...), "meta"...)
	if version == oldEnvelopeVersion {
		return aad
	}
	return append(append(aad, ':'), version...)
}

// streamAAD is public_id || "bundle" || 0x00 || "stream:v3", the AAD of
// every chunk (FORMAT.md section 5).
func (k *KeySet) streamAAD() []byte {
	aad := append(append([]byte{}, k.publicID...), "bundle"...)
	aad = append(aad, 0)
	return append(aad, streamAADSuffix...)
}

func build(secret, blobMaterial, deletion []byte) (*KeySet, error) {
	metaKey, err := derive(secret, "meta_key", 32)
	if err != nil {
		return nil, err
	}
	publicID, err := derive(secret, "public_id", publicIDLength)
	if err != nil {
		return nil, err
	}
	metadataToken, err := derive(secret, "metadata_token", 32)
	if err != nil {
		return nil, err
	}
	blobKey, err := derive(blobMaterial, "blob_key", 32)
	if err != nil {
		return nil, err
	}
	blobToken, err := derive(blobMaterial, "blob_token", 32)
	if err != nil {
		return nil, err
	}
	return &KeySet{
		shareSecret:   secret,
		metaKey:       metaKey,
		blobKey:       blobKey,
		publicID:      publicID,
		metadataToken: metadataToken,
		blobToken:     blobToken,
		deletionToken: deletion,
	}, nil
}

// derive is HKDF-SHA512 with no salt (a zero salt of the hash's length, as the
// RFC defines) and a labelled info string.
func derive(ikm []byte, name string, length int) ([]byte, error) {
	key, err := hkdf.Key(sha512.New, ikm, make([]byte, sha512.Size), derivationPrefix+":"+name, length)
	if err != nil {
		return nil, fmt.Errorf("derive %s: %w", name, err)
	}
	return key, nil
}

// passwordMaterial runs the named derivation. Its cost comes from the table
// here and from nowhere else; a name that is not in it, the empty one
// included, is refused before anything is computed.
func passwordMaterial(secret []byte, password string, kdf PasswordKDF) ([]byte, error) {
	var n int
	switch kdf {
	case PasswordKDFScrypt14:
		n = 1 << 14
	case PasswordKDFScrypt17:
		n = 1 << 17
	default:
		return nil, ErrUnknownPasswordKDF
	}
	salt, err := derive(secret, "password_salt", 32)
	if err != nil {
		return nil, err
	}
	material, err := scrypt.Key([]byte(password), salt, n, 8, 1, 32)
	if err != nil {
		return nil, fmt.Errorf("derive password key: %w", err)
	}
	return material, nil
}

func newNonce() ([]byte, error) {
	nonce := make([]byte, NonceLength)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("draw nonce: %w", err)
	}
	return nonce, nil
}

func encode(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeExact(s string, length int) ([]byte, error) {
	b, err := decodeBase64URL(s)
	if err != nil || len(b) != length {
		return nil, errors.New("wrong length")
	}
	return b, nil
}

// decodeBase64URL accepts only canonical unpadded base64url (FORMAT.md
// section 1). encoding/base64 skips line breaks even in strict mode, so the
// alphabet is checked first; Strict refuses bits set past the last byte.
func decodeBase64URL(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return nil, errors.New("not base64url")
		}
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}
