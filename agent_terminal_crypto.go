// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Hassan Khurram

package clicore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"sync"
)

// Interactive terminal session crypto (ADR-059 step 4, docs/decisions/ADR-059-terminal-protocol.md).
//
// The daemon (device) and the owner's browser each make an ephemeral P-256 key, derive two AES-256-GCM
// keys (one per direction) with HKDF-SHA-256 and exchange sealed frames through a relay that cannot read
// them. Nothing here logs, and no function returns key material except the public half of a key pair.
//
// Frames carry a per-direction sequence number that is part of the nonce and the AAD. A receiver accepts
// only a sequence number strictly greater than the last one it accepted, so a replayed, reordered or
// duplicated frame is dropped, and a frame sealed for one direction or one session never opens in another.

const (
	// TerminalProtocolTag domain-separates every hash, key and signature of this protocol.
	TerminalProtocolTag = "s2u-terminal-v1"
	// TerminalMaxCiphertext is the largest sealed frame Open will look at (a 32 KB screen plus its
	// envelope and tag). Anything bigger is refused before any crypto.
	TerminalMaxCiphertext = 48 * 1024
	// terminalMaxSeq keeps seq exactly representable in a browser's JSON numbers.
	terminalMaxSeq = 1<<53 - 1
)

// TerminalDirection names one half of a session: d2b is daemon to browser, b2d browser to daemon.
type TerminalDirection string

const (
	TerminalD2B TerminalDirection = "d2b"
	TerminalB2D TerminalDirection = "b2d"
)

// TerminalRole is which end of the session this process is.
type TerminalRole int

const (
	TerminalRoleDaemon TerminalRole = iota
	TerminalRoleBrowser
)

var (
	// ErrTerminalReplay: the sequence number is not greater than the last accepted one (or is zero).
	ErrTerminalReplay = errors.New("terminal frame sequence is not newer than the last accepted frame")
	// ErrTerminalFrame covers every other way a frame is refused: wrong key, wrong session, wrong
	// direction, altered ciphertext or AAD, oversize. Callers must not tell a remote party which.
	ErrTerminalFrame = errors.New("terminal frame is not valid")
	// ErrTerminalClosed: the session was closed locally; it neither seals nor opens anything.
	ErrTerminalClosed = errors.New("terminal session is closed")
)

// TerminalKeyPair is an ephemeral P-256 key pair for one session.
type TerminalKeyPair struct{ priv *ecdh.PrivateKey }

// NewTerminalKeyPair makes a fresh random pair.
func NewTerminalKeyPair() (*TerminalKeyPair, error) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &TerminalKeyPair{priv: k}, nil
}

// TerminalKeyPairFromScalar rebuilds a pair from a 32-byte private scalar. It exists for the
// protocol's test vectors; production code uses NewTerminalKeyPair.
func TerminalKeyPairFromScalar(scalar []byte) (*TerminalKeyPair, error) {
	k, err := ecdh.P256().NewPrivateKey(scalar)
	if err != nil {
		return nil, err
	}
	return &TerminalKeyPair{priv: k}, nil
}

// PublicKey is the 65-byte uncompressed point.
func (k *TerminalKeyPair) PublicKey() []byte { return k.priv.PublicKey().Bytes() }

// TerminalOfferMessage is what the device signing key signs:
// SHA-256(utf8(tag) 0x00 utf8(session_id) 0x00 daemon_public_65_bytes).
func TerminalOfferMessage(sessionID string, daemonPub []byte) []byte {
	h := sha256.New()
	h.Write([]byte(TerminalProtocolTag))
	h.Write([]byte{0})
	h.Write([]byte(sessionID))
	h.Write([]byte{0})
	h.Write(daemonPub)
	return h.Sum(nil)
}

// SignTerminalOffer signs the daemon's public key for a session with the device's Ed25519 signing key
// (the base64 private key stored in the credential). The result is standard base64.
func SignTerminalOffer(sessionID string, daemonPub []byte, signingPrivateKey string) (string, error) {
	if sessionID == "" || len(daemonPub) != 65 {
		return "", ErrTerminalFrame
	}
	priv, err := decodeSigningPrivateKey(signingPrivateKey)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, TerminalOfferMessage(sessionID, daemonPub))), nil
}

// VerifyTerminalOffer checks a daemon key signature against the device's signing public key.
func VerifyTerminalOffer(sessionID string, daemonPub []byte, signature, signingPublicKey string) error {
	pub, err := decodeSigningPublicKey(signingPublicKey)
	if err != nil || sessionID == "" || len(daemonPub) != 65 {
		return ErrTerminalFrame
	}
	sig, err := decodeFlexibleBase64(signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrTerminalFrame
	}
	if !ed25519.Verify(pub, TerminalOfferMessage(sessionID, daemonPub), sig) {
		return ErrTerminalFrame
	}
	return nil
}

// TerminalSession is one end of an established session. Safe for concurrent use.
type TerminalSession struct {
	id      string
	sendKey cipher.AEAD
	recvKey cipher.AEAD
	sendDir TerminalDirection
	recvDir TerminalDirection

	mu       sync.Mutex
	sendSeq  uint64 // last seq sealed
	lastRecv uint64 // last seq accepted
	closed   bool
}

// NewTerminalSession derives both directional keys from own private key and the peer's public key.
func NewTerminalSession(sessionID string, role TerminalRole, own *TerminalKeyPair, peerPub []byte) (*TerminalSession, error) {
	if sessionID == "" || own == nil || len(peerPub) != 65 {
		return nil, ErrTerminalFrame
	}
	peer, err := ecdh.P256().NewPublicKey(peerPub) // rejects points not on the curve
	if err != nil {
		return nil, ErrTerminalFrame
	}
	shared, err := own.priv.ECDH(peer)
	if err != nil {
		return nil, ErrTerminalFrame
	}
	d2b, err := terminalAEAD(shared, sessionID, TerminalD2B)
	if err != nil {
		return nil, err
	}
	b2d, err := terminalAEAD(shared, sessionID, TerminalB2D)
	if err != nil {
		return nil, err
	}
	s := &TerminalSession{id: sessionID}
	if role == TerminalRoleDaemon {
		s.sendKey, s.sendDir, s.recvKey, s.recvDir = d2b, TerminalD2B, b2d, TerminalB2D
	} else {
		s.sendKey, s.sendDir, s.recvKey, s.recvDir = b2d, TerminalB2D, d2b, TerminalD2B
	}
	return s, nil
}

func terminalKey(shared []byte, sessionID string, dir TerminalDirection) ([]byte, error) {
	return hkdf.Key(sha256.New, shared, []byte(sessionID), TerminalProtocolTag+" "+string(dir), 32)
}

func terminalAEAD(shared []byte, sessionID string, dir TerminalDirection) (cipher.AEAD, error) {
	key, err := terminalKey(shared, sessionID, dir)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func terminalNonce(seq uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

func terminalAAD(sessionID string, dir TerminalDirection, seq uint64) []byte {
	aad := make([]byte, 0, len(sessionID)+len(dir)+24)
	aad = append(aad, sessionID...)
	aad = append(aad, 0)
	aad = append(aad, dir...)
	aad = append(aad, 0)
	return strconv.AppendUint(aad, seq, 10)
}

// Seal encrypts plaintext as the next frame in this end's sending direction and returns its seq.
func (s *TerminalSession) Seal(plaintext []byte) (uint64, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, nil, ErrTerminalClosed
	}
	if s.sendSeq >= terminalMaxSeq {
		return 0, nil, errors.New("terminal session sequence exhausted")
	}
	seq := s.sendSeq + 1
	ct := s.sendKey.Seal(nil, terminalNonce(seq), plaintext, terminalAAD(s.id, s.sendDir, seq))
	s.sendSeq = seq
	return seq, ct, nil
}

// Open authenticates and decrypts one frame from the peer. The sequence number must be greater than
// the last accepted one. The last-accepted counter moves only after the frame authenticates, so a
// forged frame with a huge seq cannot lock out the real peer.
func (s *TerminalSession) Open(seq uint64, ct []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrTerminalClosed
	}
	if seq == 0 || seq > terminalMaxSeq || seq <= s.lastRecv {
		return nil, ErrTerminalReplay
	}
	if len(ct) > TerminalMaxCiphertext || len(ct) < s.recvKey.Overhead() {
		return nil, ErrTerminalFrame
	}
	pt, err := s.recvKey.Open(nil, terminalNonce(seq), ct, terminalAAD(s.id, s.recvDir, seq))
	if err != nil {
		return nil, ErrTerminalFrame
	}
	s.lastRecv = seq
	return pt, nil
}

// LastReceived is the highest accepted peer seq (the `after` cursor for the next poll).
func (s *TerminalSession) LastReceived() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastRecv
}

// Close ends the session locally: every later Seal and Open fails. Idempotent.
func (s *TerminalSession) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

func (s *TerminalSession) String() string { return fmt.Sprintf("terminal-session(%s)", s.id) }
