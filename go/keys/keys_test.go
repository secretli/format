package keys

import (
	"bytes"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func fixedSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, ShareSecretLength)
	for i := range b {
		b[i] = byte(i + 1)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestDerivationIsDeterministicAndShaped(t *testing.T) {
	a, err := FromShareSecret(fixedSecret(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := FromShareSecret(fixedSecret(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	ea, eb := a.Encoded(), b.Encoded()
	if ea != eb {
		t.Fatalf("same secret derived differently: %+v vs %+v", ea, eb)
	}
	if len(ea.PublicID) != 22 || len(ea.MetadataToken) != 43 || len(ea.BlobToken) != 43 {
		t.Errorf("unexpected lengths: id %d, metadata %d, blob %d", len(ea.PublicID), len(ea.MetadataToken), len(ea.BlobToken))
	}
	if ea.DeletionToken != "" || a.HasDeletionToken() {
		t.Error("a key set from a link must not have a deletion token")
	}
	if ea.PublicID == ea.MetadataToken[:22] || ea.MetadataToken == ea.BlobToken {
		t.Error("derived values must differ from each other")
	}
}

func TestPasswordChangesOnlyTheBlobSide(t *testing.T) {
	plain, err := FromShareSecret(fixedSecret(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	withPassword, err := FromShareSecret(fixedSecret(t), "correct horse", PasswordKDFScrypt14)
	if err != nil {
		t.Fatal(err)
	}
	ep, ew := plain.Encoded(), withPassword.Encoded()
	if ep.PublicID != ew.PublicID || ep.MetadataToken != ew.MetadataToken {
		t.Error("the public id and metadata token must not depend on the password")
	}
	if ep.BlobToken == ew.BlobToken {
		t.Error("the blob token must depend on the password")
	}
	other, err := FromShareSecret(fixedSecret(t), "wrong horse", PasswordKDFScrypt14)
	if err != nil {
		t.Fatal(err)
	}
	if other.Encoded().BlobToken == ew.BlobToken {
		t.Error("different passwords must give different blob tokens")
	}

	// Applying the password to a generated key set matches deriving with it.
	generated, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	applied, err := generated.WithPassword("pw", PasswordKDFScrypt14)
	if err != nil {
		t.Fatal(err)
	}
	derived, err := FromShareSecret(generated.Encoded().ShareSecret, "pw", PasswordKDFScrypt14)
	if err != nil {
		t.Fatal(err)
	}
	if applied.Encoded().BlobToken != derived.Encoded().BlobToken {
		t.Error("WithPassword and FromShareSecret with a password disagree")
	}
	if !applied.HasDeletionToken() || applied.Encoded().DeletionToken != generated.Encoded().DeletionToken {
		t.Error("WithPassword must keep the deletion token")
	}
}

func TestGenerateDrawsFreshSecrets(t *testing.T) {
	a, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if a.Encoded().ShareSecret == b.Encoded().ShareSecret || a.Encoded().DeletionToken == b.Encoded().DeletionToken {
		t.Error("two generated key sets share material")
	}
	if len(a.Encoded().ShareSecret) != 43 || len(a.Encoded().DeletionToken) != 43 {
		t.Errorf("unexpected lengths: secret %d, deletion %d", len(a.Encoded().ShareSecret), len(a.Encoded().DeletionToken))
	}
}

func TestRejectsMaterialOfTheWrongLength(t *testing.T) {
	if _, err := FromShareSecret(base64.RawURLEncoding.EncodeToString(make([]byte, 31)), "", ""); !errors.Is(err, ErrInvalidShareSecret) {
		t.Errorf("31 bytes: err = %v, want ErrInvalidShareSecret", err)
	}
	if _, err := FromShareSecret("not base64!", "", ""); !errors.Is(err, ErrInvalidShareSecret) {
		t.Errorf("garbage: err = %v, want ErrInvalidShareSecret", err)
	}
	ks, err := FromShareSecret(fixedSecret(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.WithDeletionToken("short"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("short deletion token: err = %v, want ErrInvalidToken", err)
	}
	// A canonical token: the last character sets no bits past the 32nd byte.
	owner, err := ks.WithDeletionToken(strings.Repeat("D", 42) + "A")
	if err != nil {
		t.Fatal(err)
	}
	if !owner.HasDeletionToken() || ks.HasDeletionToken() {
		t.Error("WithDeletionToken must return a copy with the token, leaving the original alone")
	}
}

func TestMetaEnvelopeRoundTrip(t *testing.T) {
	ks, err := FromShareSecret(fixedSecret(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	meta := Meta{Type: "bundle", PasswordProtected: true, PasswordKDF: CurrentPasswordKDF}
	envelope, err := ks.EncryptMeta(meta)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(envelope, "$")
	if len(parts) != 3 || parts[0] != "v2" {
		t.Fatalf("envelope = %q, want v2$nonce$ciphertext", envelope)
	}
	got, err := ks.DecryptMeta(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if got != meta {
		t.Errorf("meta = %+v, want %+v", got, meta)
	}

	other, err := FromShareSecret(base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.DecryptMeta(envelope); !errors.Is(err, ErrDecrypt) {
		t.Errorf("another key set: err = %v, want ErrDecrypt", err)
	}
	// Flip a bit of the ciphertext itself. Changing the last base64url
	// character would not do: unpadded base64 leaves it a few bits that
	// decoders ignore, so that change may decode to the same bytes.
	ciphertext, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	ciphertext[0] ^= 1
	tampered := parts[0] + "$" + parts[1] + "$" + base64.RawURLEncoding.EncodeToString(ciphertext)
	if _, err := ks.DecryptMeta(tampered); !errors.Is(err, ErrDecrypt) {
		t.Errorf("tampered ciphertext: err = %v, want ErrDecrypt", err)
	}
	if _, err := ks.DecryptMeta("v1$a$b"); !errors.Is(err, ErrInvalidEnvelope) {
		t.Errorf("old version: err = %v, want ErrInvalidEnvelope", err)
	}
	for _, version := range []string{"v2", "v3"} {
		if _, err := ks.DecryptMeta(version + "$short$" + parts[2]); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("%s, short nonce: err = %v, want ErrInvalidEnvelope", version, err)
		}
	}
}

func TestEncryptMetaWritesOnlyTheCurrentKDF(t *testing.T) {
	ks, err := FromShareSecret(fixedSecret(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	// A writer need not name it.
	envelope, err := ks.EncryptMeta(Meta{Type: "text", PasswordProtected: true})
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"type":"text","password_protected":true}`
	if got := strings.TrimRight(string(openMeta(t, ks, "v2", envelope)), " "); got != want {
		t.Errorf("JSON = %s, want %s", got, want)
	}
	for _, meta := range []Meta{
		{Type: "text", PasswordProtected: true, PasswordKDF: PasswordKDFScrypt17},
		{Type: "text", PasswordProtected: true, PasswordKDF: "scrypt-18"},
		{Type: "text", PasswordKDF: CurrentPasswordKDF},
	} {
		if envelope, err := ks.EncryptMeta(meta); err == nil {
			t.Errorf("%+v: written as %s, want an error", meta, envelope)
		}
	}
}

func TestAPasswordNeedsAKnownKDF(t *testing.T) {
	ks, err := FromShareSecret(fixedSecret(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	// The last one would take a petabyte if its number were used.
	for _, kdf := range []PasswordKDF{"", "scrypt", "scrypt-18", "scrypt-40"} {
		if _, err := FromShareSecret(fixedSecret(t), "pw", kdf); !errors.Is(err, ErrUnknownPasswordKDF) {
			t.Errorf("FromShareSecret with %q: err = %v, want ErrUnknownPasswordKDF", kdf, err)
		}
		if _, err := ks.WithPassword("pw", kdf); !errors.Is(err, ErrUnknownPasswordKDF) {
			t.Errorf("WithPassword with %q: err = %v, want ErrUnknownPasswordKDF", kdf, err)
		}
	}
	// A sender passes its password on whether there is one or not.
	same, err := ks.WithPassword("", CurrentPasswordKDF)
	if err != nil || same.Encoded() != ks.Encoded() {
		t.Errorf("an empty password: %v, want the same keys", err)
	}
}

// envelopeVectors is spec/vectors/envelopes.json: metadata envelopes and what
// a reader must make of them. The TypeScript reader's tests read the same
// file. sealMeta seals the envelope of a new case.
type envelopeVectors struct {
	ShareSecret string `json:"share_secret"`
	Password    string `json:"password"`
	Cases       []struct {
		Name              string `json:"name"`
		Envelope          string `json:"envelope"`
		SealedAs          string `json:"sealed_as"`
		JSON              string `json:"json"`
		Refused           string `json:"refused"`
		Type              string `json:"type"`
		PasswordProtected bool   `json:"password_protected"`
		BlobToken         string `json:"blob_token"`
	} `json:"cases"`
}

func TestDecryptMetaFollowsTheEnvelopeVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "spec", "vectors", "envelopes.json"))
	if err != nil {
		t.Fatalf("read envelope vectors: %v", err)
	}
	var vectors envelopeVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("parse envelope vectors: %v", err)
	}
	if len(vectors.Cases) == 0 {
		t.Fatal("no envelope vectors")
	}
	ks, err := FromShareSecret(vectors.ShareSecret, "", "")
	if err != nil {
		t.Fatal(err)
	}
	refusals := map[string]error{
		"does_not_open":        ErrDecrypt,
		"unknown_password_kdf": ErrUnknownPasswordKDF,
		"invalid":              ErrInvalidEnvelope,
	}
	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			// The file says what is in the envelope; hold it to that.
			if got := strings.TrimRight(string(openMeta(t, ks, c.SealedAs, c.Envelope)), " "); got != c.JSON {
				t.Errorf("sealed JSON = %s, want %s", got, c.JSON)
			}
			meta, err := ks.DecryptMeta(c.Envelope)
			if c.Refused != "" {
				want, ok := refusals[c.Refused]
				if !ok {
					t.Fatalf("no such refusal: %q", c.Refused)
				}
				if !errors.Is(err, want) {
					t.Errorf("got %+v, %v; want %v", meta, err, want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if meta.Type != c.Type || meta.PasswordProtected != c.PasswordProtected {
				t.Errorf("meta = %+v, want type %s, password_protected %t", meta, c.Type, c.PasswordProtected)
			}
			password := ""
			if meta.PasswordProtected {
				password = vectors.Password
			}
			blob, err := FromShareSecret(vectors.ShareSecret, password, meta.PasswordKDF)
			if err != nil {
				t.Fatal(err)
			}
			if got := blob.Encoded().BlobToken; got != c.BlobToken {
				t.Errorf("blob token = %s with %q, want %s", got, meta.PasswordKDF, c.BlobToken)
			}
		})
	}
}

// metaAADSuffix is what follows the public id in an envelope's AAD, written
// out here rather than taken from the code under test.
func metaAADSuffix(version string) string {
	if version == "v2" {
		return "meta"
	}
	return "meta:" + version
}

// openMeta returns an envelope's plaintext, padding included. version is the
// one it was sealed as, whatever its label says.
func openMeta(t *testing.T, ks *KeySet, version, envelope string) []byte {
	t.Helper()
	parts := strings.Split(envelope, "$")
	nonce, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.NewX(ks.metaKey)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, append(bytes.Clone(ks.publicID), metaAADSuffix(version)...))
	if err != nil {
		t.Fatal(err)
	}
	return plaintext
}

// sealMeta seals any plaintext as an envelope, as older writers did and ones
// that broke the format would.
func sealMeta(t *testing.T, ks *KeySet, version, plaintext string) string {
	t.Helper()
	nonce := make([]byte, NonceLength)
	aead, err := chacha20poly1305.NewX(ks.metaKey)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := aead.Seal(nil, nonce, []byte(plaintext), append(bytes.Clone(ks.publicID), metaAADSuffix(version)...))
	return version + "$" + base64.RawURLEncoding.EncodeToString(nonce) + "$" + base64.RawURLEncoding.EncodeToString(ciphertext)
}

func TestMetaEnvelopeIsPadded(t *testing.T) {
	ks, err := FromShareSecret(fixedSecret(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, meta := range []Meta{{Type: "text"}, {Type: "bundle", PasswordProtected: true, PasswordKDF: CurrentPasswordKDF}} {
		envelope, err := ks.EncryptMeta(meta)
		if err != nil {
			t.Fatal(err)
		}
		// 512 bytes of plaintext: 528 of ciphertext, 704 characters, behind
		// "v2$", 32 characters of nonce and "$".
		if len(envelope) != 740 {
			t.Errorf("%+v: envelope is %d characters, want 740", meta, len(envelope))
		}
		plaintext := openMeta(t, ks, "v2", envelope)
		encoded, err := json.Marshal(Meta{Type: meta.Type, PasswordProtected: meta.PasswordProtected})
		if err != nil {
			t.Fatal(err)
		}
		want := string(encoded) + strings.Repeat(" ", 512-len(encoded))
		if string(plaintext) != want {
			t.Errorf("plaintext = %q, want the JSON and spaces to 512 bytes", plaintext)
		}
	}
}

func TestMetaPaddingIsBounded(t *testing.T) {
	for _, c := range []struct{ n, want int }{
		{0, 512}, {41, 512}, {512, 512}, {513, 544}, {1000, 1024}, {4097, 4352},
		{5900, 6101}, {6000, 6101}, {6101, 6101}, {6102, 6102}, {10000, 10000},
	} {
		if got := metaPaddedLength(c.n); got != c.want {
			t.Errorf("metaPaddedLength(%d) = %d, want %d", c.n, got, c.want)
		}
	}
	ks, err := FromShareSecret(fixedSecret(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	// The JSON around the type is 38 bytes. At 6,000 bytes it would round to
	// 6,144, which the server would refuse: the envelope stops at 8,192.
	const around = len(`{"type":"","password_protected":false}`)
	for _, c := range []struct{ typeLength, plaintext int }{{6000 - around, 6101}, {6200 - around, 6200}} {
		meta := Meta{Type: strings.Repeat("x", c.typeLength)}
		envelope, err := ks.EncryptMeta(meta)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(openMeta(t, ks, "v2", envelope)); got != c.plaintext {
			t.Errorf("type of %d: plaintext %d bytes, want %d", c.typeLength, got, c.plaintext)
		}
		// Only text and bundle are types a reader accepts (FORMAT.md section 4).
		if _, err := ks.DecryptMeta(envelope); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("type of %d: err = %v, want ErrInvalidEnvelope", c.typeLength, err)
		}
	}
	envelope, err := ks.EncryptMeta(Meta{Type: strings.Repeat("x", 6000-around)})
	if err != nil {
		t.Fatal(err)
	}
	if len(envelope) != 8192 {
		t.Errorf("clamped envelope is %d characters, want 8,192", len(envelope))
	}
}

func TestOldAndOddEnvelopesStillOpen(t *testing.T) {
	ks, err := FromShareSecret(fixedSecret(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	for plaintext, want := range map[string]Meta{
		// Unpadded, with the name old envelopes carried.
		`{"type":"bundle","password_protected":true,"bundle_name":"Secretli bundle (2 files)"}`: {Type: "bundle", PasswordProtected: true, PasswordKDF: PasswordKDFScrypt14},
		`{"type":"text","password_protected":false}`:                                            {Type: "text"},
		"{\"type\":\"text\",\"password_protected\":true} \t\r\n  ":                              {Type: "text", PasswordProtected: true, PasswordKDF: PasswordKDFScrypt14},
		`{"password_protected":true,"later":[1,2],"type":"bundle"}` + strings.Repeat(" ", 600):  {Type: "bundle", PasswordProtected: true, PasswordKDF: PasswordKDFScrypt14},
	} {
		got, err := ks.DecryptMeta(sealMeta(t, ks, "v2", plaintext))
		if err != nil || got != want {
			t.Errorf("%q: got %+v (%v), want %+v", plaintext, got, err, want)
		}
	}
	if _, err := ks.DecryptMeta(sealMeta(t, ks, "v2", `{"type":"text"} x`)); !errors.Is(err, ErrInvalidEnvelope) {
		t.Errorf("trailing garbage: err = %v, want ErrInvalidEnvelope", err)
	}
}

func TestChunkNonceLayout(t *testing.T) {
	prefix := make([]byte, ChunkPrefixLength)
	for i := range prefix {
		prefix[i] = 0xa0 + byte(i)
	}
	nonce, err := chunkNonce(prefix, 0x0102030405, true)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append(append([]byte{}, prefix...), 0, 0, 1, 2, 3, 4, 5), 1)
	if !bytes.Equal(nonce, want) {
		t.Errorf("nonce = %x, want %x", nonce, want)
	}
	nonce, err = chunkNonce(prefix, MaxChunkIndex, false)
	if err != nil {
		t.Fatal(err)
	}
	want = append(append(append([]byte{}, prefix...), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff), 0)
	if !bytes.Equal(nonce, want) {
		t.Errorf("nonce = %x, want %x", nonce, want)
	}
	for _, index := range []int64{-1, MaxChunkIndex + 1} {
		if _, err := chunkNonce(prefix, index, false); err == nil {
			t.Errorf("index %d: want an error", index)
		}
	}
	if _, err := chunkNonce(prefix[:15], 0, false); err == nil {
		t.Error("a 15-byte prefix: want an error")
	}
}

func TestChunksAreBoundToTheirPlace(t *testing.T) {
	ks, err := FromShareSecret(fixedSecret(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	prefix := bytes.Repeat([]byte{7}, ChunkPrefixLength)
	plaintext := []byte("a piece of the stream")
	chunk, err := ks.EncryptChunk(prefix, 3, false, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunk) != len(plaintext)+ChunkOverhead {
		t.Fatalf("chunk is %d bytes, want %d", len(chunk), len(plaintext)+ChunkOverhead)
	}

	// The same seal, built by hand from FORMAT.md section 5.
	nonce := append(append(append([]byte{}, prefix...), 0, 0, 0, 0, 0, 0, 3), 0)
	aad := append(append(append([]byte{}, ks.publicID...), "bundle"...), 0)
	aad = append(aad, "stream:v3"...)
	aead, err := chacha20poly1305.NewX(ks.blobKey)
	if err != nil {
		t.Fatal(err)
	}
	if want := aead.Seal(nil, nonce, plaintext, aad); !bytes.Equal(chunk, want) {
		t.Errorf("chunk = %x, want %x", chunk, want)
	}

	got, err := ks.DecryptChunk(prefix, 3, false, chunk)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("open = %q, %v", got, err)
	}
	otherPrefix := bytes.Repeat([]byte{8}, ChunkPrefixLength)
	for name, open := range map[string]func() ([]byte, error){
		"another index":  func() ([]byte, error) { return ks.DecryptChunk(prefix, 4, false, chunk) },
		"as the last":    func() ([]byte, error) { return ks.DecryptChunk(prefix, 3, true, chunk) },
		"another prefix": func() ([]byte, error) { return ks.DecryptChunk(otherPrefix, 3, false, chunk) },
		"too short":      func() ([]byte, error) { return ks.DecryptChunk(prefix, 3, false, chunk[:ChunkOverhead-1]) },
	} {
		if _, err := open(); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: err = %v, want ErrDecrypt", name, err)
		}
	}
	other, err := FromShareSecret(base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.DecryptChunk(prefix, 3, false, chunk); !errors.Is(err, ErrDecrypt) {
		t.Errorf("other keys: err = %v, want ErrDecrypt", err)
	}
}

func TestDecryptMetaAcceptsOnlyTheEnvelopesShape(t *testing.T) {
	ks, err := FromShareSecret(fixedSecret(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	// For version 3, a secret with a password names its derivation as well.
	inVersion3 := strings.NewReplacer(`"password_protected":true`, `"password_protected":true,"password_kdf":"scrypt-17"`)
	for _, c := range []struct {
		plaintext string
		want      *Meta
	}{
		{`{"type":"text","password_protected":false}`, &Meta{Type: "text"}},
		{`{"type":"bundle","password_protected":true}   `, &Meta{Type: "bundle", PasswordProtected: true}},
		{`{"password_protected":false,"type":"text","bundle_name":"x","new":[1]}`, &Meta{Type: "text"}},
		{`{"type":"text","type":"bundle","password_protected":false}`, &Meta{Type: "bundle"}},
		{`null`, nil},
		{`[]`, nil},
		{`"text"`, nil},
		{`{}`, nil},
		{`{"type":"text"}`, nil},
		{`{"password_protected":false}`, nil},
		{`{"type":"note","password_protected":false}`, nil},
		{`{"type":null,"password_protected":false}`, nil},
		{`{"type":1,"password_protected":false}`, nil},
		{`{"TYPE":"text","password_protected":false}`, nil},
		{`{"type":"text","Password_Protected":false}`, nil},
		{`{"type":"text","password_protected":"no"}`, nil},
		{`{"type":"text","password_protected":0}`, nil},
		{`{"type":"text","password_protected":null}`, nil},
		{"\ufeff{\"type\":\"text\",\"password_protected\":false}", nil},
		{"{\"type\":\"text\",\"password_protected\":false,\"x\":\"\xff\"}", nil},
	} {
		for _, version := range []string{"v2", "v3"} {
			plaintext, kdf := c.plaintext, PasswordKDFScrypt14
			if version == "v3" {
				plaintext, kdf = inVersion3.Replace(plaintext), PasswordKDFScrypt17
			}
			got, err := ks.DecryptMeta(sealMeta(t, ks, version, plaintext))
			if c.want == nil {
				if !errors.Is(err, ErrInvalidEnvelope) {
					t.Errorf("%s, %q: got %+v, %v; want ErrInvalidEnvelope", version, plaintext, got, err)
				}
				continue
			}
			want := *c.want
			if want.PasswordProtected {
				want.PasswordKDF = kdf
			}
			if err != nil || got != want {
				t.Errorf("%s, %q: got %+v, %v; want %+v", version, plaintext, got, err, want)
			}
		}
	}
}

func TestBase64URLMustBeCanonical(t *testing.T) {
	good := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if _, err := FromShareSecret(good, "", ""); err != nil {
		t.Fatalf("canonical secret: %v", err)
	}
	for name, encoded := range map[string]string{
		"padded":                 base64.URLEncoding.EncodeToString(make([]byte, 32)),
		"standard alphabet":      strings.Repeat("+", 42) + "A",
		"line break inside":      good[:20] + "\n" + good[20:],
		"carriage return at end": good + "\r",
		"space inside":           good[:20] + " " + good[21:],
		"bits past the end":      good[:42] + "B",
	} {
		if _, err := FromShareSecret(encoded, "", ""); !errors.Is(err, ErrInvalidShareSecret) {
			t.Errorf("%s: err = %v, want ErrInvalidShareSecret", name, err)
		}
	}
}
