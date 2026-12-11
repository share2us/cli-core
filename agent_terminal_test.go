// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Hassan Khurram

package clicore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

type termVectors struct {
	SessionID     string   `json:"session_id"`
	DaemonScalar  string   `json:"daemon_private_scalar_hex"`
	BrowserScalar string   `json:"browser_private_scalar_hex"`
	DaemonPub     string   `json:"daemon_public_uncompressed_b64"`
	BrowserPub    string   `json:"browser_public_uncompressed_b64"`
	Shared        string   `json:"shared_secret_hex"`
	KeyD2B        string   `json:"key_d2b_hex"`
	KeyB2D        string   `json:"key_b2d_hex"`
	D2B           termCase `json:"d2b_case"`
	B2D           termCase `json:"b2d_case"`
}

type termCase struct {
	AADHex    string `json:"aad_hex"`
	CT        string `json:"ciphertext_b64"`
	NonceHex  string `json:"nonce_hex"`
	Plaintext string `json:"plaintext"`
	Seq       uint64 `json:"seq"`
}

func loadTermVectors(t *testing.T) termVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/adr059-terminal-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v termVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func vectorPairs(t *testing.T, v termVectors) (*TerminalKeyPair, *TerminalKeyPair) {
	t.Helper()
	d, err := TerminalKeyPairFromScalar(mustHex(t, v.DaemonScalar))
	if err != nil {
		t.Fatal(err)
	}
	b, err := TerminalKeyPairFromScalar(mustHex(t, v.BrowserScalar))
	if err != nil {
		t.Fatal(err)
	}
	return d, b
}

// Every value of the Go-generated vectors (copied from docs/decisions/ADR-059-terminal-vectors.json)
// must be reproduced byte for byte; the browser implementation is held to the same file.
func TestTerminalVectorsReproduce(t *testing.T) {
	v := loadTermVectors(t)
	d, b := vectorPairs(t, v)
	if got := base64.StdEncoding.EncodeToString(d.PublicKey()); got != v.DaemonPub {
		t.Fatalf("daemon public = %s", got)
	}
	if got := base64.StdEncoding.EncodeToString(b.PublicKey()); got != v.BrowserPub {
		t.Fatalf("browser public = %s", got)
	}
	shared, err := d.priv.ECDH(b.priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(shared) != v.Shared {
		t.Fatalf("shared = %x", shared)
	}
	if k, _ := terminalKey(shared, v.SessionID, TerminalD2B); hex.EncodeToString(k) != v.KeyD2B {
		t.Fatalf("d2b key = %x", k)
	}
	if k, _ := terminalKey(shared, v.SessionID, TerminalB2D); hex.EncodeToString(k) != v.KeyB2D {
		t.Fatalf("b2d key = %x", k)
	}
	for _, c := range []struct {
		name string
		dir  TerminalDirection
		c    termCase
	}{{"d2b", TerminalD2B, v.D2B}, {"b2d", TerminalB2D, v.B2D}} {
		if got := terminalNonce(c.c.Seq); hex.EncodeToString(got) != c.c.NonceHex {
			t.Fatalf("%s nonce = %x", c.name, got)
		}
		if got := terminalAAD(v.SessionID, c.dir, c.c.Seq); hex.EncodeToString(got) != c.c.AADHex {
			t.Fatalf("%s aad = %x", c.name, got)
		}
		aead, err := terminalAEAD(shared, v.SessionID, c.dir)
		if err != nil {
			t.Fatal(err)
		}
		ct := aead.Seal(nil, terminalNonce(c.c.Seq), []byte(c.c.Plaintext), terminalAAD(v.SessionID, c.dir, c.c.Seq))
		if !bytes.Equal(ct, mustB64(t, c.c.CT)) {
			t.Fatalf("%s ciphertext differs: %s", c.name, base64.StdEncoding.EncodeToString(ct))
		}
	}
}

// The Session type, opening the vector ciphertexts as each end of the session.
func TestTerminalSessionOpensVectorFrames(t *testing.T) {
	v := loadTermVectors(t)
	d, b := vectorPairs(t, v)
	daemon, err := NewTerminalSession(v.SessionID, TerminalRoleDaemon, d, b.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	browser, err := NewTerminalSession(v.SessionID, TerminalRoleBrowser, b, d.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	pt, err := browser.Open(v.D2B.Seq, mustB64(t, v.D2B.CT))
	if err != nil || string(pt) != v.D2B.Plaintext {
		t.Fatalf("browser opened d2b: %q %v", pt, err)
	}
	pt, err = daemon.Open(v.B2D.Seq, mustB64(t, v.B2D.CT))
	if err != nil || string(pt) != v.B2D.Plaintext {
		t.Fatalf("daemon opened b2d: %q %v", pt, err)
	}
	// Seal of the first d2b frame equals the vector (seq 1, same plaintext).
	seq, ct, err := daemon.Seal([]byte(v.D2B.Plaintext))
	if err != nil || seq != 1 || !bytes.Equal(ct, mustB64(t, v.D2B.CT)) {
		t.Fatalf("Seal seq=%d err=%v match=%v", seq, err, bytes.Equal(ct, mustB64(t, v.D2B.CT)))
	}
}

func termPair(t *testing.T) (*TerminalSession, *TerminalSession) {
	t.Helper()
	d, _ := NewTerminalKeyPair()
	b, _ := NewTerminalKeyPair()
	ds, err := NewTerminalSession("sid-1", TerminalRoleDaemon, d, b.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	bs, err := NewTerminalSession("sid-1", TerminalRoleBrowser, b, d.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return ds, bs
}

func TestTerminalRoundTripAndMonotonicSeq(t *testing.T) {
	ds, bs := termPair(t)
	for i := 1; i <= 3; i++ {
		seq, ct, err := bs.Seal([]byte("k"))
		if err != nil || seq != uint64(i) {
			t.Fatalf("seal %d: %d %v", i, seq, err)
		}
		if pt, err := ds.Open(seq, ct); err != nil || string(pt) != "k" {
			t.Fatalf("open %d: %q %v", i, pt, err)
		}
	}
	if ds.LastReceived() != 3 {
		t.Fatalf("last = %d", ds.LastReceived())
	}
}

func TestTerminalReplayAndOutOfOrderDropped(t *testing.T) {
	ds, bs := termPair(t)
	s1, c1, _ := bs.Seal([]byte("a"))
	s2, c2, _ := bs.Seal([]byte("b"))
	if _, err := ds.Open(s2, c2); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.Open(s2, c2); !errors.Is(err, ErrTerminalReplay) {
		t.Fatalf("replay: %v", err)
	}
	if _, err := ds.Open(s1, c1); !errors.Is(err, ErrTerminalReplay) {
		t.Fatalf("out of order: %v", err)
	}
	if _, err := ds.Open(0, c1); !errors.Is(err, ErrTerminalReplay) {
		t.Fatalf("seq 0: %v", err)
	}
}

func TestTerminalForgedHighSeqDoesNotLockOutRealPeer(t *testing.T) {
	ds, bs := termPair(t)
	if _, err := ds.Open(1_000_000, bytes.Repeat([]byte{1}, 40)); err == nil {
		t.Fatal("forged frame accepted")
	}
	s, c, _ := bs.Seal([]byte("x"))
	if _, err := ds.Open(s, c); err != nil {
		t.Fatalf("real frame refused after a forgery: %v", err)
	}
}

func TestTerminalWrongDirectionRefused(t *testing.T) {
	ds, bs := termPair(t)
	// A daemon frame fed back to the daemon (reflection) and a browser frame fed to the browser.
	s, c, _ := ds.Seal([]byte("screen"))
	if _, err := ds.Open(s, c); !errors.Is(err, ErrTerminalFrame) {
		t.Fatalf("reflected d2b opened by daemon: %v", err)
	}
	s, c, _ = bs.Seal([]byte("key"))
	if _, err := bs.Open(s, c); !errors.Is(err, ErrTerminalFrame) {
		t.Fatalf("reflected b2d opened by browser: %v", err)
	}
}

func TestTerminalTamperedAndWrongSessionRefused(t *testing.T) {
	ds, bs := termPair(t)
	s, c, _ := bs.Seal([]byte("secret"))
	flipped := append([]byte(nil), c...)
	flipped[0] ^= 1
	if _, err := ds.Open(s, flipped); !errors.Is(err, ErrTerminalFrame) {
		t.Fatalf("tampered ct: %v", err)
	}
	// A different seq changes nonce and AAD: the same ciphertext must not open as another frame.
	if _, err := ds.Open(s+1, c); !errors.Is(err, ErrTerminalFrame) {
		t.Fatalf("seq-shifted ct: %v", err)
	}
	if _, err := ds.Open(s, c[:len(c)-1]); !errors.Is(err, ErrTerminalFrame) {
		t.Fatalf("truncated ct: %v", err)
	}
	// Same keys, different session id: derives different keys, so nothing opens.
	d, _ := NewTerminalKeyPair()
	b, _ := NewTerminalKeyPair()
	a1, _ := NewTerminalSession("sid-A", TerminalRoleDaemon, d, b.PublicKey())
	b1, _ := NewTerminalSession("sid-A", TerminalRoleBrowser, b, d.PublicKey())
	a2, _ := NewTerminalSession("sid-B", TerminalRoleDaemon, d, b.PublicKey())
	seq, ct, _ := b1.Seal([]byte("x"))
	if _, err := a2.Open(seq, ct); !errors.Is(err, ErrTerminalFrame) {
		t.Fatalf("wrong session id: %v", err)
	}
	if _, err := a1.Open(seq, ct); err != nil {
		t.Fatalf("right session id: %v", err)
	}
	// A third party's key cannot open it either.
	e, _ := NewTerminalKeyPair()
	es, _ := NewTerminalSession("sid-A", TerminalRoleDaemon, e, b.PublicKey())
	if _, err := es.Open(seq, ct); !errors.Is(err, ErrTerminalFrame) {
		t.Fatalf("wrong key: %v", err)
	}
}

func TestTerminalOversizeAndClosedRefused(t *testing.T) {
	ds, bs := termPair(t)
	if _, err := ds.Open(1, make([]byte, TerminalMaxCiphertext+1)); !errors.Is(err, ErrTerminalFrame) {
		t.Fatalf("oversize: %v", err)
	}
	s, c, _ := bs.Seal([]byte("x"))
	ds.Close()
	if _, err := ds.Open(s, c); !errors.Is(err, ErrTerminalClosed) {
		t.Fatalf("closed open: %v", err)
	}
	if _, _, err := ds.Seal([]byte("x")); !errors.Is(err, ErrTerminalClosed) {
		t.Fatalf("closed seal: %v", err)
	}
}

func TestTerminalBadPeerKeyRefused(t *testing.T) {
	d, _ := NewTerminalKeyPair()
	for name, pub := range map[string][]byte{
		"short":       make([]byte, 10),
		"off curve":   append([]byte{4}, bytes.Repeat([]byte{1}, 64)...),
		"compressed":  append([]byte{2}, bytes.Repeat([]byte{1}, 32)...),
		"all zero 65": make([]byte, 65),
	} {
		if _, err := NewTerminalSession("sid", TerminalRoleDaemon, d, pub); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if _, err := NewTerminalSession("", TerminalRoleDaemon, d, d.PublicKey()); err == nil {
		t.Fatal("empty session id accepted")
	}
}

func TestTerminalOfferSignature(t *testing.T) {
	v := loadTermVectors(t)
	d, _ := vectorPairs(t, v)
	pair, _ := NewSigningKeyPair()
	sig, err := SignTerminalOffer(v.SessionID, d.PublicKey(), pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTerminalOffer(v.SessionID, d.PublicKey(), sig, pair.PublicKey); err != nil {
		t.Fatal(err)
	}
	other, _ := NewSigningKeyPair()
	otherPub, _ := NewTerminalKeyPair()
	for name, fn := range map[string]func() error{
		"wrong signer":     func() error { return VerifyTerminalOffer(v.SessionID, d.PublicKey(), sig, other.PublicKey) },
		"wrong session id": func() error { return VerifyTerminalOffer("other", d.PublicKey(), sig, pair.PublicKey) },
		"wrong daemon key": func() error { return VerifyTerminalOffer(v.SessionID, otherPub.PublicKey(), sig, pair.PublicKey) },
		"garbage sig":      func() error { return VerifyTerminalOffer(v.SessionID, d.PublicKey(), "AAAA", pair.PublicKey) },
	} {
		if fn() == nil {
			t.Fatalf("%s verified", name)
		}
	}
	// Message layout: SHA-256 over tag 0x00 id 0x00 pub.
	if len(TerminalOfferMessage(v.SessionID, d.PublicKey())) != 32 {
		t.Fatal("message is not a SHA-256 digest")
	}
}

func TestTerminalClientMethods(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		switch {
		case strings.HasSuffix(r.URL.Path, "/terminal/offer"):
			var in TerminalOffer
			_ = json.NewDecoder(r.Body).Decode(&in)
			_ = json.NewEncoder(w).Encode(map[string]string{"session_id": in.SessionID})
		case strings.HasSuffix(r.URL.Path, "/poll"):
			_, _ = w.Write([]byte(`{"state":"open","browser_pub":"QQ==","inputs":[{"seq":4,"ct":"Yg=="}]}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Token: "t"}
	ctx := context.Background()
	id, err := c.OfferTerminal(ctx, "ap 1", TerminalOffer{SessionID: "s-1", DaemonPub: "x", Signature: "y"})
	if err != nil || id != "s-1" {
		t.Fatalf("offer: %q %v", id, err)
	}
	p, err := c.PollTerminal(ctx, "s-1", 3, 99)
	if err != nil || p.State != "open" || len(p.Inputs) != 1 || p.Inputs[0].Seq != 4 {
		t.Fatalf("poll: %+v %v", p, err)
	}
	if err := c.PostTerminalFrame(ctx, "s-1", 2, "ct"); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseTerminal(ctx, "s-1", "expired"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"POST /v1/agent/approvals/ap%201/terminal/offer",
		"GET /v1/agent/terminals/s-1/poll?after=3&wait=25",
		"POST /v1/agent/terminals/s-1/frames",
		"POST /v1/agent/terminals/s-1/close",
	}
	if strings.Join(seen, "|") != strings.Join(want, "|") {
		t.Fatalf("requests = %v", seen)
	}
}
