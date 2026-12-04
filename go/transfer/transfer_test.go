package transfer

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secretli/format/go/cpace"
)

const (
	testLink   = "https://secretli.example/s#AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE"
	testOrigin = "https://secretli.example"
)

var testSID = randomBytes(SIDSize)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// relayPair is both sides' views of one in-memory transfer, with the
// server's rules: legs written once, delivering ends the transfer, a close
// the other side sees, and waits that block until their leg exists.
type relayPair struct {
	mu       sync.Mutex
	changed  chan struct{}
	answer   *Answer
	delivery []byte
	closed   string
}

func newRelayPair() *relayPair { return &relayPair{changed: make(chan struct{})} }

func (r *relayPair) notifyLocked() {
	close(r.changed)
	r.changed = make(chan struct{})
}

// waitFor hands out a written leg even after the transfer closed.
func waitFor[T any](ctx context.Context, r *relayPair, read func() (T, bool)) (T, error) {
	for {
		r.mu.Lock()
		value, ok := read()
		closed, changed := r.closed, r.changed
		r.mu.Unlock()
		if ok {
			return value, nil
		}
		if closed != "" {
			return value, &EndedError{Reason: closed}
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return value, ctx.Err()
		}
	}
}

func (r *relayPair) Close(_ context.Context, reason CloseReason) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed == "" {
		r.closed = string(reason)
	}
	r.notifyLocked()
	return nil
}

func (r *relayPair) closedWith() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

type senderSide struct{ *relayPair }

func (s senderSide) AwaitAnswer(ctx context.Context) (Answer, error) {
	return waitFor(ctx, s.relayPair, func() (Answer, bool) {
		if s.answer == nil {
			return Answer{}, false
		}
		return *s.answer, true
	})
}

func (s senderSide) Deliver(_ context.Context, sealed []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed != "" {
		return &EndedError{Reason: s.closed}
	}
	s.delivery, s.closed = sealed, "done"
	s.notifyLocked()
	return nil
}

type receiverSide struct{ *relayPair }

func (s receiverSide) Answer(_ context.Context, answer Answer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed != "" {
		return &EndedError{Reason: s.closed}
	}
	if s.answer != nil {
		return errors.New("answered twice")
	}
	s.answer = &answer
	s.notifyLocked()
	return nil
}

func (s receiverSide) AwaitDelivery(ctx context.Context) ([]byte, error) {
	return waitFor(ctx, s.relayPair, func() ([]byte, bool) { return s.delivery, s.delivery != nil })
}

func party(words ...string) Party {
	return Party{Words: [2]string{words[0], words[1]}, SID: testSID, Origin: testOrigin}
}

// meddling is what a relay in the middle changes: the encapsulation key on
// its way to the receiver, the answer on its way to the sender.
type meddling struct {
	encapsulationKey func([]byte) []byte
	answer           func(Answer) Answer
}

// meddlingSender is the sender's side of a relay that changes the answer.
type meddlingSender struct {
	senderSide
	change func(Answer) Answer
}

func (s meddlingSender) AwaitAnswer(ctx context.Context) (Answer, error) {
	answer, err := s.senderSide.AwaitAnswer(ctx)
	if err != nil {
		return answer, err
	}
	return s.change(answer), nil
}

// handOver runs both roles at once, the sender with its party and the
// receiver with its own.
func handOver(t *testing.T, relay *relayPair, sender, receiver Party) (sendErr error, link string, receiveErr error) {
	t.Helper()
	return handOverThrough(t, relay, sender, receiver, meddling{})
}

// handOverThrough is handOver over a relay that meddles with the legs.
func handOverThrough(t *testing.T, relay *relayPair, sender, receiver Party, m meddling) (sendErr error, link string, receiveErr error) {
	t.Helper()
	if m.encapsulationKey == nil {
		m.encapsulationKey = func(ek []byte) []byte { return ek }
	}
	if m.answer == nil {
		m.answer = func(a Answer) Answer { return a }
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	offer, err := NewOffer(sender)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() { sendErr = Send(ctx, meddlingSender{senderSide{relay}, m.answer}, sender, offer, testLink) })
	wg.Go(func() {
		link, receiveErr = Receive(ctx, receiverSide{relay}, receiver, offer.Share, m.encapsulationKey(offer.EncapsulationKey))
	})
	wg.Wait()
	return sendErr, link, receiveErr
}

func TestHandsTheLinkToAReceiverWithTheSameWords(t *testing.T) {
	relay := newRelayPair()

	sendErr, link, receiveErr := handOver(t, relay, party("acid", "rocket"), party("acid", "rocket"))

	if sendErr != nil || receiveErr != nil {
		t.Fatalf("send: %v, receive: %v", sendErr, receiveErr)
	}
	if link != testLink {
		t.Errorf("received %q", link)
	}
	if relay.closedWith() != "done" {
		t.Errorf("closed with %q", relay.closedWith())
	}
}

func TestNeverDeliversWhenTheWordsDiffer(t *testing.T) {
	relay := newRelayPair()

	sendErr, _, receiveErr := handOver(t, relay, party("acid", "rocket"), party("acid", "robe"))

	if !errors.Is(sendErr, ErrCodeMismatch) || !errors.Is(receiveErr, ErrCodeMismatch) {
		t.Fatalf("send: %v, receive: %v", sendErr, receiveErr)
	}
	if relay.closedWith() != "mismatch" || relay.delivery != nil {
		t.Errorf("closed with %q, delivered %v", relay.closedWith(), relay.delivery != nil)
	}
}

func TestIsBoundToTheOrigin(t *testing.T) {
	other := party("acid", "rocket")
	other.Origin = "https://evil.example"

	sendErr, _, _ := handOver(t, newRelayPair(), party("acid", "rocket"), other)

	if !errors.Is(sendErr, ErrCodeMismatch) {
		t.Errorf("send: %v", sendErr)
	}
}

func TestIsBoundToTheSession(t *testing.T) {
	other := party("acid", "rocket")
	other.SID = randomBytes(SIDSize)

	sendErr, _, _ := handOver(t, newRelayPair(), party("acid", "rocket"), other)

	if !errors.Is(sendErr, ErrCodeMismatch) {
		t.Errorf("send: %v", sendErr)
	}
}

func TestRefusesAnOfferThatIsNoValidShare(t *testing.T) {
	relay := newRelayPair()

	offer, err := NewOffer(party("acid", "rocket"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = Receive(context.Background(), receiverSide{relay}, party("acid", "rocket"), bytes.Repeat([]byte{0xff}, 32), offer.EncapsulationKey)

	if !errors.Is(err, ErrCodeMismatch) {
		t.Errorf("receive: %v", err)
	}
	if relay.closedWith() != "mismatch" {
		t.Errorf("closed with %q", relay.closedWith())
	}
}

func TestReportsATransferTheSenderCancelled(t *testing.T) {
	relay := newRelayPair()
	offer, err := NewOffer(party("acid", "rocket"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := Receive(context.Background(), receiverSide{relay}, party("acid", "rocket"), offer.Share, offer.EncapsulationKey)
		done <- err
	}()

	// Cancel only once the receiver has answered and is waiting.
	if _, err := (senderSide{relay}).AwaitAnswer(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = relay.Close(context.Background(), Cancelled)

	ended, ok := errors.AsType[*EndedError](<-done)
	if !ok || ended.Reason != "cancelled" {
		t.Errorf("receive: %v", ended)
	}
}

func TestSendRefusesALinkTooLongBeforeWaiting(t *testing.T) {
	offer, err := NewOffer(party("acid", "rocket"))
	if err != nil {
		t.Fatal(err)
	}
	err = Send(context.Background(), senderSide{newRelayPair()}, party("acid", "rocket"), offer, strings.Repeat("x", MaxLinkSize+1))
	if !errors.Is(err, ErrLinkTooLong) {
		t.Errorf("send: %v", err)
	}
}

func TestSealedLink(t *testing.T) {
	keys, err := DeriveKeys(randomBytes(64), randomBytes(KEMSharedSecretSize), testSID)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(keys.Confirm, keys.Payload) {
		t.Error("confirmation and payload keys are the same")
	}

	short, err := Seal(keys.Payload, testSID, "https://a.example/s#x")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := Seal(keys.Payload, testSID, testLink)
	if err != nil {
		t.Fatal(err)
	}
	if len(short) != SealedSize || len(sealed) != SealedSize {
		t.Errorf("sizes %d and %d, want %d", len(short), len(sealed), SealedSize)
	}
	if link, err := Open(keys.Payload, testSID, sealed); err != nil || link != testLink {
		t.Errorf("Open = %q, %v", link, err)
	}

	tampered := bytes.Clone(sealed)
	tampered[40] ^= 1
	for name, open := range map[string]func() (string, error){
		"tampered":      func() (string, error) { return Open(keys.Payload, testSID, tampered) },
		"other session": func() (string, error) { return Open(keys.Payload, make([]byte, SIDSize), sealed) },
		"wrong size":    func() (string, error) { return Open(keys.Payload, testSID, sealed[1:]) },
	} {
		if _, err := open(); !errors.Is(err, ErrCodeMismatch) {
			t.Errorf("%s: %v", name, err)
		}
	}

	if _, err := Seal(keys.Payload, testSID, strings.Repeat("x", MaxLinkSize+1)); !errors.Is(err, ErrLinkTooLong) {
		t.Errorf("long link: %v", err)
	}
	if _, err := Seal(keys.Payload, testSID, strings.Repeat("x", MaxLinkSize)); err != nil {
		t.Errorf("longest link: %v", err)
	}
}

// expectMismatch checks that neither side got or gave the link, and that
// the transfer ended as a mismatch.
func expectMismatch(t *testing.T, relay *relayPair, sendErr, receiveErr error) {
	t.Helper()
	if !errors.Is(sendErr, ErrCodeMismatch) || !errors.Is(receiveErr, ErrCodeMismatch) {
		t.Errorf("send: %v, receive: %v", sendErr, receiveErr)
	}
	if relay.closedWith() != "mismatch" || relay.delivery != nil {
		t.Errorf("closed with %q, delivered %v", relay.closedWith(), relay.delivery != nil)
	}
}

func TestOfferCarriesAFreshEncapsulationKey(t *testing.T) {
	first, err := NewOffer(party("acid", "rocket"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewOffer(party("acid", "rocket"))
	if err != nil {
		t.Fatal(err)
	}
	if len(first.EncapsulationKey) != EncapsulationKeySize || EncapsulationKeySize != 1184 || KEMCiphertextSize != 1088 {
		t.Errorf("encapsulation key of %d bytes; sizes %d and %d", len(first.EncapsulationKey), EncapsulationKeySize, KEMCiphertextSize)
	}
	if bytes.Equal(first.EncapsulationKey, second.EncapsulationKey) {
		t.Error("two offers share an encapsulation key")
	}
}

// A relay that swaps the encapsulation key for its own learns the shared
// secret, but the two sides then disagree on it and on the key in the tag.
func TestNeverDeliversWhenTheEncapsulationKeyWasSubstituted(t *testing.T) {
	relay := newRelayPair()
	other, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}

	sendErr, _, receiveErr := handOverThrough(t, relay, party("acid", "rocket"), party("acid", "rocket"), meddling{
		encapsulationKey: func([]byte) []byte { return other.EncapsulationKey().Bytes() },
	})

	expectMismatch(t, relay, sendErr, receiveErr)
}

// A changed ciphertext is not an error of its own: ML-KEM's implicit
// rejection gives the sender another shared secret, so the tag differs.
func TestNeverDeliversWhenTheCiphertextWasTamperedWith(t *testing.T) {
	for _, at := range []int{0, KEMCiphertextSize / 2, KEMCiphertextSize - 1} {
		relay := newRelayPair()

		sendErr, _, receiveErr := handOverThrough(t, relay, party("acid", "rocket"), party("acid", "rocket"), meddling{
			answer: func(a Answer) Answer {
				a.Ciphertext = bytes.Clone(a.Ciphertext)
				a.Ciphertext[at] ^= 1
				return a
			},
		})

		expectMismatch(t, relay, sendErr, receiveErr)
	}
}

// A relay in the middle that kept the sender's key from the receiver would
// have to send on a ciphertext of its own making. It opens to another
// secret than the receiver's, and the receiver's tag does not cover it.
func TestNeverDeliversACiphertextForAnotherKey(t *testing.T) {
	relay := newRelayPair()
	other, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}

	sendErr, _, receiveErr := handOverThrough(t, relay, party("acid", "rocket"), party("acid", "rocket"), meddling{
		answer: func(a Answer) Answer {
			_, a.Ciphertext = other.EncapsulationKey().Encapsulate()
			return a
		},
	})

	expectMismatch(t, relay, sendErr, receiveErr)
}

func TestRefusesACiphertextOfTheWrongSize(t *testing.T) {
	for name, resize := range map[string]func([]byte) []byte{
		"one short": func(ct []byte) []byte { return ct[:KEMCiphertextSize-1] },
		"one long":  func(ct []byte) []byte { return append(bytes.Clone(ct), 0) },
		"empty":     func([]byte) []byte { return []byte{} },
		"missing":   func([]byte) []byte { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			relay := newRelayPair()

			sendErr, _, receiveErr := handOverThrough(t, relay, party("acid", "rocket"), party("acid", "rocket"), meddling{
				answer: func(a Answer) Answer {
					a.Ciphertext = resize(a.Ciphertext)
					return a
				},
			})

			expectMismatch(t, relay, sendErr, receiveErr)
		})
	}
}

// kemCoefficients is how many coefficients an ML-KEM-768 encapsulation key
// begins with: three polynomials of 256, 12 bits each, before the seed.
const kemCoefficients = 3 * 256

// withCoefficient is an encapsulation key with one of its coefficients set.
func withCoefficient(ek []byte, index int, value uint16) []byte {
	out := bytes.Clone(ek)
	at := index * 3 / 2
	if index%2 == 0 {
		out[at] = byte(value)
		out[at+1] = out[at+1]&0xf0 | byte(value>>8)
	} else {
		out[at] = out[at]&0x0f | byte(value<<4)
		out[at+1] = byte(value >> 4)
	}
	return out
}

func TestRefusesAnEncapsulationKeyThatIsNotOne(t *testing.T) {
	offer, err := NewOffer(party("acid", "rocket"))
	if err != nil {
		t.Fatal(err)
	}
	// FIPS 203's check of an encapsulation key (section 7.2) refuses one
	// with a coefficient that is not below the modulus q = 3329: q itself is
	// the first such value, 0xfff the last that 12 bits hold.
	const q = 3329
	valid := offer.EncapsulationKey
	// One below q is still a key, so the cases sit on the boundary.
	for _, index := range []int{0, kemCoefficients - 1} {
		if _, err := mlkem.NewEncapsulationKey768(withCoefficient(valid, index, q-1)); err != nil {
			t.Fatalf("coefficient %d of q-1: %v", index, err)
		}
	}

	for name, ek := range map[string][]byte{
		"one short":                 valid[:EncapsulationKeySize-1],
		"one long":                  append(bytes.Clone(valid), 0),
		"empty":                     {},
		"missing":                   nil,
		"a ciphertext instead":      make([]byte, KEMCiphertextSize),
		"a coefficient of q":        withCoefficient(valid, 0, q),
		"a coefficient above q":     withCoefficient(valid, 0, 0xfff),
		"the last coefficient at q": withCoefficient(valid, kemCoefficients-1, q),
	} {
		t.Run(name, func(t *testing.T) {
			relay := newRelayPair()

			_, err := Receive(context.Background(), receiverSide{relay}, party("acid", "rocket"), offer.Share, ek)

			if !errors.Is(err, ErrCodeMismatch) {
				t.Errorf("receive: %v", err)
			}
			if relay.closedWith() != "mismatch" || relay.answer != nil {
				t.Errorf("closed with %q, answered %v", relay.closedWith(), relay.answer != nil)
			}
		})
	}
}

// v1Party is version 1 of the transfer, CPace alone, as a client that was
// not updated runs it: its channel identifier, its labels, its tag.
type v1Party struct{ Party }

func (p v1Party) generator() []byte {
	return cpace.Generator(Password(p.Words), []byte("secretli-transfer-v1 "+p.Origin), p.SID)
}

func (p v1Party) share(t *testing.T) (scalar, share []byte) {
	t.Helper()
	scalar, err := cpace.SampleScalar()
	if err != nil {
		t.Fatal(err)
	}
	share, err = cpace.Share(p.generator(), scalar)
	if err != nil {
		t.Fatal(err)
	}
	return scalar, share
}

// answer is the version 1 answer leg to a sender's share: no ciphertext.
func (p v1Party) answer(t *testing.T, senderShare []byte) Answer {
	t.Helper()
	scalar, share := p.share(t)
	k, err := cpace.ScalarMultVfy(scalar, senderShare)
	if err != nil {
		t.Fatal(err)
	}
	isk := cpace.ISK(p.SID, k, senderShare, []byte("sender"), share, []byte("receiver"))
	confirm, err := hkdf.Key(sha512.New, isk, p.SID, "secretli transfer v1 confirm", 32)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha512.New, confirm)
	mac.Write([]byte("receiver"))
	mac.Write(senderShare)
	mac.Write(share)
	return Answer{Share: share, Confirmation: mac.Sum(nil)[:32]}
}

// A version 1 receiver with the right words answers without a ciphertext.
// The sender never falls back to CPace alone.
func TestNeverDeliversToAVersion1Receiver(t *testing.T) {
	relay := newRelayPair()
	p := party("acid", "rocket")
	offer, err := NewOffer(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := (receiverSide{relay}).Answer(context.Background(), v1Party{p}.answer(t, offer.Share)); err != nil {
		t.Fatal(err)
	}

	err = Send(context.Background(), senderSide{relay}, p, offer, testLink)

	if !errors.Is(err, ErrCodeMismatch) {
		t.Errorf("send: %v", err)
	}
	if relay.closedWith() != "mismatch" || relay.delivery != nil {
		t.Errorf("closed with %q, delivered %v", relay.closedWith(), relay.delivery != nil)
	}
}

// Nor to one that does send a ciphertext but derives its keys as version 1
// did: the channel identifier and the labels differ.
func TestNeverDeliversToAVersion1ReceiverThatAddsACiphertext(t *testing.T) {
	relay := newRelayPair()
	p := party("acid", "rocket")
	offer, err := NewOffer(p)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := mlkem.NewEncapsulationKey768(offer.EncapsulationKey)
	if err != nil {
		t.Fatal(err)
	}
	answer := v1Party{p}.answer(t, offer.Share)
	_, answer.Ciphertext = ek.Encapsulate()
	if err := (receiverSide{relay}).Answer(context.Background(), answer); err != nil {
		t.Fatal(err)
	}

	err = Send(context.Background(), senderSide{relay}, p, offer, testLink)

	if !errors.Is(err, ErrCodeMismatch) || relay.delivery != nil {
		t.Errorf("send: %v, delivered %v", err, relay.delivery != nil)
	}
}

// A version 1 sender offers a share and no encapsulation key. The receiver
// answers nothing, so it proves nothing about the words to a peer that
// could not keep a recording closed.
func TestNeverAnswersAVersion1Sender(t *testing.T) {
	relay := newRelayPair()
	p := party("acid", "rocket")
	_, share := v1Party{p}.share(t)

	_, err := Receive(context.Background(), receiverSide{relay}, p, share, nil)

	if !errors.Is(err, ErrCodeMismatch) {
		t.Errorf("receive: %v", err)
	}
	if relay.closedWith() != "mismatch" || relay.answer != nil {
		t.Errorf("closed with %q, answered %v", relay.closedWith(), relay.answer != nil)
	}
}

func TestKeysNeedBothSecrets(t *testing.T) {
	isk, ss := randomBytes(64), randomBytes(KEMSharedSecretSize)
	keys, err := DeriveKeys(isk, ss, testSID)
	if err != nil {
		t.Fatal(err)
	}
	for name, derive := range map[string]func() (Keys, error){
		"another shared secret": func() (Keys, error) { return DeriveKeys(isk, randomBytes(KEMSharedSecretSize), testSID) },
		"another session key":   func() (Keys, error) { return DeriveKeys(randomBytes(64), ss, testSID) },
		"another session":       func() (Keys, error) { return DeriveKeys(isk, ss, randomBytes(SIDSize)) },
	} {
		other, err := derive()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(keys.Confirm, other.Confirm) || bytes.Equal(keys.Payload, other.Payload) {
			t.Errorf("%s gives the same keys", name)
		}
	}
	// The two parts are joined without a length prefix, so their sizes are fixed.
	for name, derive := range map[string]func() (Keys, error){
		"no shared secret":    func() (Keys, error) { return DeriveKeys(isk, nil, testSID) },
		"short shared secret": func() (Keys, error) { return DeriveKeys(isk, ss[:31], testSID) },
		"short session key":   func() (Keys, error) { return DeriveKeys(isk[:63], ss, testSID) },
	} {
		if _, err := derive(); err == nil {
			t.Errorf("%s: derived keys", name)
		}
	}
}

func TestTagCoversTheEncapsulationKeyAndTheCiphertext(t *testing.T) {
	key, ya, yb := randomBytes(32), randomBytes(32), randomBytes(32)
	ek, ct := randomBytes(EncapsulationKeySize), randomBytes(KEMCiphertextSize)
	tag := ConfirmationTag(key, ya, yb, ek, ct)
	if len(tag) != ConfirmationSize {
		t.Errorf("tag of %d bytes", len(tag))
	}
	otherEK, otherCT := bytes.Clone(ek), bytes.Clone(ct)
	otherEK[EncapsulationKeySize-1] ^= 1
	otherCT[KEMCiphertextSize-1] ^= 1
	if bytes.Equal(tag, ConfirmationTag(key, ya, yb, otherEK, ct)) {
		t.Error("the tag ignores the encapsulation key")
	}
	if bytes.Equal(tag, ConfirmationTag(key, ya, yb, ek, otherCT)) {
		t.Error("the tag ignores the ciphertext")
	}
}

func TestChannelIdentifierNamesVersionAndPrimitives(t *testing.T) {
	got := string(ChannelIdentifier("https://secretli.app"))
	if want := "secretli-transfer-v2 ristretto255+mlkem768 https://secretli.app"; got != want {
		t.Errorf("channel identifier %q, want %q", got, want)
	}
}
