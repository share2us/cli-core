// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Hassan Khurram

package lanshare

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultPort is the first port a receiver tries when none is pinned.
	DefaultPort = 4300
	// portRangeEnd is the last port in the auto-bind range (inclusive).
	portRangeEnd = 4600
	// maxTransferBytes is an absolute ceiling on a single transfer, independent
	// of the size the sender declares. A hostile peer cannot fill the receiver's
	// disk by declaring a tiny size and streaming forever (the stream is held to
	// the declared size, see receiveToFile) nor by declaring an absurd one.
	maxTransferBytes int64 = 1 << 40 // 1 TiB
)

// Auth modes reported in ListenInfo.Mode.
const (
	ModePassword = "password"
	ModeAllowIP  = "allow-ip"
	ModeOpen     = "open"
)

// ReceiveOptions configures a single inbound transfer.
type ReceiveOptions struct {
	// Bind is the interface address to listen on ("" = all interfaces).
	Bind string
	// Port pins the listen port. 0 = auto-scan DefaultPort..portRangeEnd. A
	// pinned port that is unavailable is a hard error (no fallback).
	Port int
	// Password sets an explicit receive password (PAKE). Empty + !NoPassword +
	// no AllowIPs => a passphrase is auto-generated.
	Password string
	// NoPassword opens the receiver with no password (caller should warn).
	NoPassword bool
	// AllowIPs restricts accepted source IPs. With AllowIPs and no password, the
	// mode is allow-ip (network-identity auth).
	AllowIPs []string
	// Identity is this device's PERSISTENT Ed25519 identity key. When set, the
	// listener's certificate carries a device card (devicecard.go) so a scan can
	// learn who this device is — its stable fingerprint and its name — instead of
	// only the per-session certificate fingerprint, which changes every time the
	// receiver restarts. Optional: without it the listener behaves exactly as it
	// did before, and peers see an address with no name.
	Identity ed25519.PrivateKey
	// DeviceName is the display name published in that card. Ignored without
	// Identity, since an unsigned name is the attacker-choosable label the card
	// exists to replace.
	DeviceName string
	// IsTrustedSender reports whether a VERIFIED sender identity key belongs to a
	// device the receiver has already trusted (ADR-034: the server-signed trust
	// list). A trusted sender may transfer without the receiver's password.
	//
	// This replaces the former TrustedIPs, which granted the same password bypass
	// on the strength of a source IP — an address an attacker on the same LAN can
	// take, which downgraded the receiver's authentication from a PAKE to "who
	// currently answers to that IP". The identity key is proven against this TLS
	// session's channel binding, so it cannot be taken that way.
	IsTrustedSender func(senderKey []byte) bool
	// DestDir is where files land (default ~/s2u, created if missing).
	DestDir string
	// Overwrite permits replacing an existing destination file.
	Overwrite bool
	// HandshakeTimeout bounds per-connection setup (default 30s).
	HandshakeTimeout time.Duration
	// OnListen fires once the listener is up, before accepting.
	OnListen func(ListenInfo)
	// OnProgress fires as bytes arrive.
	OnProgress func(received, total int64)
	// OnRequest, if set, is consulted after a sender authenticates but before the
	// transfer is accepted, with the sender IP and declared file name/size.
	// Returning false declines it (the sender is told; the receiver keeps
	// listening). This drives an interactive accept/reject prompt for discovered
	// / open receivers (abuse control for "nearby devices" sharing).
	OnRequest func(RequestInfo) bool
	// Loop keeps the receiver running after each completed transfer instead of
	// returning, so one listener accepts many files (a persistent "serve" mode
	// for a discoverable device). OnReceived fires per completed transfer.
	Loop       bool
	OnReceived func(ReceiveResult)
	// OnTransferStart, if set, fires once an approved transfer begins receiving,
	// with its details and a cancel function. cancel(keepPartial) stops THIS
	// transfer only, without touching the listener or other in-flight transfers:
	// keepPartial=true leaves the partial on disk so the sender can resume it
	// later (a "pause"); keepPartial=false discards it (a "cancel"). Resume is
	// only possible for a push the sender marked resumable (its SHA was declared).
	OnTransferStart func(info RequestInfo, cancel func(keepPartial bool))
}

// RequestInfo describes an inbound transfer an authenticated sender is offering,
// passed to ReceiveOptions.OnRequest for an accept/reject decision. SenderKey is
// the sender's verified Ed25519 identity public key (nil for an anonymous
// sender); SenderName is its self-declared display label (cosmetic — trust must
// key off IdentityFingerprint(SenderKey), never the name).
type RequestInfo struct {
	PeerIP     string
	Name       string
	Size       int64
	IsDir      bool
	SenderKey  []byte
	SenderName string
}

// ListenInfo describes a live receiver.
type ListenInfo struct {
	BindAddr    string
	Port        int
	Fingerprint string // self-signed cert SHA-256 (for QR / pairing)
	// IdentityFingerprint is this device's STABLE fingerprint, when an Identity
	// was supplied. Fingerprint above changes every session, so it is the wrong
	// thing to show as "this device's code" and the wrong thing for a peer to
	// remember; this is the value that matches what the other end sees on the
	// card and in the transfer prompt.
	IdentityFingerprint string
	Passphrase          string // effective password in password mode; "" otherwise
	Mode                string // ModePassword | ModeAllowIP | ModeOpen
	// AppVersion is the Share2Us build stamp of the advertising device, surfaced
	// so a peer can show which version is on the other end before sending. It is
	// the app's value (the CLI/GUI sets it); lanshare never fills it in. Empty
	// when the advertiser did not supply one, so older peers are unaffected.
	AppVersion string
	// MinPeer is the oldest peer build this advertiser will transfer with, so a
	// peer can refuse before starting an incompatible transfer. Defaults to
	// MinCompatibleVersion when the app leaves it blank; set to "-" to advertise
	// none (older peers simply fall back to their own floor).
	MinPeer string
}

// ReceiveResult reports a completed transfer. SenderKey is the peer's verified
// Ed25519 identity public key (populated on a broadcast Download from the
// broadcaster's proof; nil otherwise).
type ReceiveResult struct {
	Name      string
	Path      string
	Bytes     int64
	SHA256    string
	PeerIP    string
	SenderKey []byte
}

// Receive opens a listener, accepts connections until one completes a full
// authenticated transfer, writes the file atomically into DestDir, and returns.
// Connections that fail allow-ip, TLS, auth, or local checks are closed and the
// listener keeps waiting (so junk/probe connections cannot abort a receive).
func Receive(ctx context.Context, opts ReceiveOptions) (ReceiveResult, error) {
	if opts.HandshakeTimeout == 0 {
		opts.HandshakeTimeout = 30 * time.Second
	}
	destDir, err := resolveDestDir(opts.DestDir)
	if err != nil {
		return ReceiveResult{}, err
	}
	opts.DestDir = destDir

	// Effective auth mode.
	password := opts.Password
	if password == "" && !opts.NoPassword && len(opts.AllowIPs) == 0 {
		gen, gerr := GeneratePassphrase(DefaultPassphraseWords)
		if gerr != nil {
			return ReceiveResult{}, gerr
		}
		password = gen
	}
	mode := ModeOpen
	switch {
	case password != "":
		mode = ModePassword
	case len(opts.AllowIPs) > 0:
		mode = ModeAllowIP
	}

	allow, err := parseAllowIPs(opts.AllowIPs)
	if err != nil {
		return ReceiveResult{}, err
	}
	cert, fingerprint, err := generateEphemeralCert(opts.Identity, opts.DeviceName)
	if err != nil {
		return ReceiveResult{}, err
	}

	ln, port, err := listen(opts.Bind, opts.Port)
	if err != nil {
		return ReceiveResult{}, err
	}
	defer ln.Close()
	tlsLn := tls.NewListener(ln, serverTLSConfig(cert))

	if opts.OnListen != nil {
		opts.OnListen(ListenInfo{
			BindAddr:            opts.Bind,
			Port:                port,
			Fingerprint:         fingerprint,
			IdentityFingerprint: identityFingerprintOf(opts.Identity),
			Passphrase:          password,
			Mode:                mode,
		})
	}

	// Close the listener when the context is cancelled so Accept unblocks.
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	throttle := newIPThrottle(10, 5*time.Second)
	inflight := newInflightCap(2) // ≤2 concurrent connections per source IP
	sem := make(chan struct{}, 8) // ≤8 concurrent transfers overall (serve mode)
	for {
		conn, aerr := tlsLn.Accept()
		if aerr != nil {
			if ctx.Err() != nil {
				return ReceiveResult{}, ctx.Err()
			}
			return ReceiveResult{}, fmt.Errorf("lanshare: accept: %w", aerr)
		}
		// Cheap anti-abuse guards before any TLS/crypto work: a per-IP rate
		// throttle and a per-IP in-flight cap, so one peer can't flood the
		// receiver or occupy many worker slots.
		ip := remoteIP(conn)
		if !throttle.allow(ip) || !inflight.acquire(ip) {
			_ = conn.Close()
			continue
		}
		if !opts.Loop {
			// One-shot receive: serial; the first completed transfer returns.
			res, done, herr := handleConn(ctx, conn, opts, password, allow)
			inflight.release(ip)
			if done {
				return res, herr
			}
			continue
		}
		// Serve (discoverable) mode: handle connections concurrently, bounded by
		// sem, so one slow approval prompt can't block all other receiving.
		sem <- struct{}{}
		go func(conn net.Conn, ip string) {
			defer func() { inflight.release(ip); <-sem }()
			res, done, herr := handleConn(ctx, conn, opts, password, allow)
			if done && herr == nil && opts.OnReceived != nil {
				opts.OnReceived(res)
			}
		}(conn, ip)
	}
}

// inflightCap bounds concurrent in-progress connections per source IP, so a
// single peer cannot occupy many worker slots (a spam/DoS guard layered on top
// of the per-IP rate throttle).
type inflightCap struct {
	mu  sync.Mutex
	n   map[string]int
	max int
}

func newInflightCap(max int) *inflightCap {
	return &inflightCap{n: make(map[string]int), max: max}
}

func (c *inflightCap) acquire(ip string) bool {
	if ip == "" {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n[ip] >= c.max {
		return false
	}
	c.n[ip]++
	return true
}

func (c *inflightCap) release(ip string) {
	if ip == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n[ip] > 0 {
		c.n[ip]--
		if c.n[ip] == 0 {
			delete(c.n, ip)
		}
	}
}

// ipThrottle bounds connection attempts per source IP over a sliding window, so
// a single flooding peer cannot pin the open receive port doing crypto work.
type ipThrottle struct {
	mu     sync.Mutex
	seen   map[string][]time.Time
	max    int
	window time.Duration
}

func newIPThrottle(max int, window time.Duration) *ipThrottle {
	return &ipThrottle{seen: make(map[string][]time.Time), max: max, window: window}
}

func (t *ipThrottle) allow(ip string) bool {
	if ip == "" {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	// Opportunistically prune the whole map to bound memory.
	if len(t.seen) > 1024 {
		for k, ts := range t.seen {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) > t.window {
				delete(t.seen, k)
			}
		}
	}
	kept := t.seen[ip][:0]
	for _, ts := range t.seen[ip] {
		if now.Sub(ts) < t.window {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= t.max {
		t.seen[ip] = kept
		return false
	}
	t.seen[ip] = append(kept, now)
	return true
}

// handleConn processes a single inbound connection. done=true means this
// connection produced a terminal result (success, or a hard local error like an
// overwrite refusal) and Receive should return; done=false means the peer was
// rejected and the listener should keep waiting.
func handleConn(ctx context.Context, conn net.Conn, opts ReceiveOptions, password string, allow []net.IP) (ReceiveResult, bool, error) {
	closeConn := true
	defer func() {
		if closeConn {
			_ = conn.Close()
		}
	}()

	peerIP := remoteIP(conn)
	if len(allow) > 0 && !ipAllowed(peerIP, allow) {
		return ReceiveResult{}, false, nil // silently drop disallowed sources
	}

	_ = conn.SetDeadline(time.Now().Add(opts.HandshakeTimeout))
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return ReceiveResult{}, false, nil
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return ReceiveResult{}, false, nil
	}

	var h hello
	if err := readControl(conn, msgHello, &h); err != nil {
		return ReceiveResult{}, false, nil
	}
	if h.Version != protocolVersion {
		sendError(conn, "unsupported protocol version")
		return ReceiveResult{}, false, nil
	}
	if h.Size < 0 || h.Size > maxTransferBytes {
		sendError(conn, "declared transfer size is out of range")
		return ReceiveResult{}, false, nil
	}

	// Optional sender identity: verify the Ed25519 proof is bound to this TLS
	// session. Present-but-invalid is rejected (an impersonation attempt); absent
	// leaves the sender anonymous.
	var senderKey []byte
	if len(h.IdentityPub) > 0 || len(h.IdentitySig) > 0 {
		if len(h.IdentityPub) != ed25519.PublicKeySize || len(h.IdentitySig) != ed25519.SignatureSize {
			sendError(conn, "malformed sender identity")
			return ReceiveResult{}, false, nil
		}
		ekm, err := exportKeyingMaterial(tlsConn)
		if err != nil {
			sendError(conn, "channel binding failed")
			return ReceiveResult{}, false, nil
		}
		if !ed25519.Verify(ed25519.PublicKey(h.IdentityPub), identityMessage(ekm), h.IdentitySig) {
			sendError(conn, "sender identity verification failed")
			return ReceiveResult{}, false, nil
		}
		senderKey = h.IdentityPub
	}

	// Whether this sender is a device the receiver has already trusted. Checked
	// only against the key just VERIFIED above — never the peer address.
	trustedSender := senderKey != nil && opts.IsTrustedSender != nil && opts.IsTrustedSender(senderKey)

	// Authenticate. The PAKE runs iff the SENDER offered a password (keeps both
	// sides in lockstep). Authorization: a password sender must pass the PAKE; a
	// no-password sender is accepted only when the receiver has no password OR the
	// sender proved a trusted identity.
	if h.HasPassword {
		if password == "" {
			sendError(conn, "this receiver is not expecting a password")
			return ReceiveResult{}, false, nil
		}
		ekm, err := exportKeyingMaterial(tlsConn)
		if err != nil {
			sendError(conn, "channel binding failed")
			return ReceiveResult{}, false, nil
		}
		if err := pakeReceiver(conn, ekm, []byte(password)); err != nil {
			sendError(conn, "authentication failed")
			return ReceiveResult{}, false, nil // wrong password: keep waiting
		}
	} else if password != "" && !trustedSender {
		sendError(conn, "this receiver requires a password (--password)")
		return ReceiveResult{}, false, nil
	}

	// Resolve + guard the destination path FIRST. The name the user is asked to
	// approve must be the name that lands on disk, and a name destPath would
	// refuse (separators, control characters, direction overrides) must never
	// be shown at all: it used to reach the prompt raw, so a peer could write
	// terminal escapes into the approval line itself (§AJ #7).
	outPath, err := destPath(opts.DestDir, h.Name)
	if err != nil {
		sendError(conn, err.Error())
		return ReceiveResult{}, false, nil
	}

	// Interactive approval: let the receiver accept or reject this specific
	// transfer (sender + file already known) before anything lands. A decline is
	// not an error — the receiver keeps listening.
	if opts.OnRequest != nil {
		// Approval may take user time; extend the deadline past the handshake
		// budget so a considered "accept" isn't killed mid-decision.
		_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
		if !opts.OnRequest(RequestInfo{PeerIP: peerIP, Name: filepath.Base(outPath), Size: h.Size, IsDir: h.IsDir, SenderKey: senderKey, SenderName: SanitizeName(h.SenderName)}) {
			_ = writeJSON(conn, msgAccept, accept{OK: false, Reason: "declined by the receiver"})
			return ReceiveResult{}, false, nil
		}
	}
	if _, statErr := os.Stat(outPath); statErr == nil && !opts.Overwrite {
		reason := fmt.Sprintf("%q already exists; re-run the receiver with --overwrite", filepath.Base(outPath))
		_ = writeJSON(conn, msgAccept, accept{OK: false, Reason: reason})
		return ReceiveResult{}, true, errors.New("lanshare: " + reason)
	}

	// Resume an interrupted push, but ONLY when the sender declared both that it
	// can resume and the whole-file digest. The digest is what makes this safe:
	// the partial is named by CONTENT, so a half-received file can never be
	// spliced onto a different file that merely shares a name and size.
	partialPath := ""
	resumeAt := int64(0)
	if h.SupportsResume && h.SHA256 != "" && !h.IsDir {
		partialPath = filepath.Join(filepath.Dir(outPath), partialName(h.SHA256, h.Name, h.Size))
		resumeAt = resumeOffset(partialPath, h.Size)
	}

	if err := writeJSON(conn, msgAccept, accept{OK: true, ResumeOffset: resumeAt}); err != nil {
		return ReceiveResult{}, false, nil
	}

	// Per-transfer cancellation. OnTransferStart hands the caller a cancel it can
	// call to stop THIS transfer alone (the shared ctx would stop the whole
	// listener). keepPartial=false discards the partial so nothing is left to
	// resume; true leaves it for the sender to continue from.
	rctx := ctx
	var discard atomic.Bool
	if opts.OnTransferStart != nil {
		var tcancel context.CancelFunc
		rctx, tcancel = context.WithCancel(ctx)
		defer tcancel()
		info := RequestInfo{PeerIP: peerIP, Name: filepath.Base(outPath), Size: h.Size, IsDir: h.IsDir, SenderKey: senderKey, SenderName: SanitizeName(h.SenderName)}
		opts.OnTransferStart(info, func(keepPartial bool) {
			if !keepPartial {
				discard.Store(true)
			}
			tcancel()
		})
	}

	// Receive the stream into a temp file in the destination dir, then rename.
	//
	// The deadline used to be cleared outright, leaving the transfer bounded
	// only by the 60-second per-frame read deadline inside the loops: a peer
	// could drip one frame every 59 seconds and hold the receiver's connection
	// for as long as it liked (§AJ #31). Give the whole transfer a deadline
	// derived from the size the sender declared, so a real transfer -- even a
	// slow one -- always finishes inside it and a stalling one does not.
	_ = conn.SetDeadline(transferDeadline(time.Now(), h.Size))
	var (
		written int64
		sum     string
		rerr    error
	)
	if partialPath != "" {
		written, sum, rerr = receiveResumableToFile(rctx, conn, partialPath, outPath, resumeAt, h.Size, h.SHA256, opts.Overwrite, opts.OnProgress, &discard)
	} else {
		written, sum, rerr = receiveToFile(rctx, conn, outPath, h.Size, opts.Overwrite, opts.OnProgress)
	}
	if rerr != nil {
		sendError(conn, "write failed")
		return ReceiveResult{}, true, rerr
	}
	_ = writeJSON(conn, msgDone, done{OK: true, Bytes: written, SHA256: sum})

	return ReceiveResult{
		Name:   filepath.Base(outPath),
		Path:   outPath,
		Bytes:  written,
		SHA256: sum,
		PeerIP: peerIP,
	}, true, nil
}

// receiveResumableToFile is receiveToFile with a resumable, deterministically
// named partial file.
//
// The partial is KEPT on a mid-transfer failure (that is the whole point) but
// dropped whenever it cannot be trusted: an over-long stream, a short stream, or
// a final digest that does not match what the sender declared. Keeping a partial
// we know to be wrong would poison every later attempt, since the next resume
// would build on top of it.
func receiveResumableToFile(ctx context.Context, conn net.Conn, partialPath, outPath string, offset, total int64, wantSHA string, overwrite bool, onProgress func(received, total int64), discardOnCancel *atomic.Bool) (int64, string, error) {
	digest := sha256.New()
	var (
		f   *os.File
		err error
	)
	if offset > 0 {
		f, err = os.OpenFile(partialPath, os.O_RDWR, 0o600)
		if err != nil {
			return 0, "", err
		}
		// Re-hash what we already hold so the final digest covers the whole file,
		// then truncate to exactly the resume point in case of a torn tail.
		if _, err := io.CopyN(digest, f, offset); err != nil {
			f.Close()
			return 0, "", fmt.Errorf("lanshare: re-hash partial: %w", err)
		}
		if err := f.Truncate(offset); err != nil {
			f.Close()
			return 0, "", err
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			f.Close()
			return 0, "", err
		}
	} else {
		f, err = os.OpenFile(partialPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return 0, "", err
		}
	}
	received := offset
	closed := false
	drop := func() { // the partial is untrustworthy: do not leave it to be resumed
		if !closed {
			_ = f.Close()
			closed = true
		}
		_ = os.Remove(partialPath)
	}
	for {
		select {
		case <-ctx.Done():
			if discardOnCancel != nil && discardOnCancel.Load() {
				drop() // a cancel (not a pause): leave nothing to resume
			} else if !closed {
				_ = f.Close() // a pause: keep the partial, which is what resume is for
			}
			return 0, "", ctx.Err()
		default:
		}
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		typ, payload, ferr := readFrame(conn, maxDataFrame)
		if ferr != nil {
			if !closed {
				_ = f.Close()
			}
			return 0, "", fmt.Errorf("lanshare: read stream: %w", ferr)
		}
		switch typ {
		case msgData:
			received += int64(len(payload))
			if received > total {
				drop()
				return 0, "", fmt.Errorf("lanshare: sender exceeded declared size (%d > %d bytes)", received, total)
			}
			if _, werr := f.Write(payload); werr != nil {
				if !closed {
					_ = f.Close()
				}
				return 0, "", werr
			}
			_, _ = digest.Write(payload)
			if onProgress != nil {
				onProgress(received, total)
			}
		case msgEOF:
			if received != total {
				drop()
				return 0, "", fmt.Errorf("lanshare: incomplete transfer: got %d of %d bytes", received, total)
			}
			sum := hex.EncodeToString(digest.Sum(nil))
			if wantSHA != "" && sum != wantSHA {
				// Refuse to PLACE a file we know is wrong. Without this the
				// receiver would write corruption to the destination and only the
				// sender would notice, after the fact.
				drop()
				return 0, "", errors.New("lanshare: integrity check failed (sha256 mismatch)")
			}
			if err := f.Sync(); err != nil {
				return 0, "", err
			}
			if err := f.Close(); err != nil {
				return 0, "", err
			}
			closed = true
			if err := placeFile(partialPath, outPath, overwrite); err != nil {
				return 0, "", err
			}
			return received, sum, nil
		default:
			drop()
			return 0, "", fmt.Errorf("lanshare: unexpected frame type %d during transfer", typ)
		}
	}
}

// receiveToFile reads msgData frames until msgEOF, hashing, writing atomically.
func receiveToFile(ctx context.Context, conn net.Conn, outPath string, total int64, overwrite bool, onProgress func(received, total int64)) (int64, string, error) {
	dir := filepath.Dir(outPath)
	tmp, err := os.CreateTemp(dir, ".s2u-partial-*")
	if err != nil {
		return 0, "", fmt.Errorf("lanshare: temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return 0, "", err
	}

	digest := sha256.New()
	var received int64
	for {
		select {
		case <-ctx.Done():
			return 0, "", ctx.Err()
		default:
		}
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		typ, payload, ferr := readFrame(conn, maxDataFrame)
		if ferr != nil {
			return 0, "", fmt.Errorf("lanshare: read stream: %w", ferr)
		}
		switch typ {
		case msgData:
			// Hold the stream to the size the sender declared, so a peer cannot
			// declare a tiny size and stream forever to fill the disk.
			received += int64(len(payload))
			if received > total {
				return 0, "", fmt.Errorf("lanshare: sender exceeded declared size (%d > %d bytes)", received, total)
			}
			if _, werr := tmp.Write(payload); werr != nil {
				return 0, "", werr
			}
			_, _ = digest.Write(payload)
			if onProgress != nil {
				onProgress(received, total)
			}
		case msgEOF:
			if received != total {
				return 0, "", fmt.Errorf("lanshare: incomplete transfer: got %d of %d bytes", received, total)
			}
			if err := tmp.Sync(); err != nil {
				return 0, "", err
			}
			if err := tmp.Close(); err != nil {
				return 0, "", err
			}
			if err := placeFile(tmpName, outPath, overwrite); err != nil {
				return 0, "", err
			}
			cleanup = false
			return received, hex.EncodeToString(digest.Sum(nil)), nil
		default:
			return 0, "", fmt.Errorf("lanshare: unexpected frame type %d during transfer", typ)
		}
	}
}

// placeFile moves the staged temp file to outPath. Without overwrite it uses a
// hard link, which fails atomically if outPath already exists — closing the race
// between handleConn's earlier existence check and here, so a file that appears
// mid-transfer can no longer be silently clobbered. With overwrite it renames
// (replacing the name; os.Rename does not write through a symlink at the target).
func placeFile(tmpName, outPath string, overwrite bool) error {
	if overwrite {
		if err := os.Rename(tmpName, outPath); err != nil {
			return fmt.Errorf("lanshare: finalize %s: %w", outPath, err)
		}
		return nil
	}
	if err := os.Link(tmpName, outPath); err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("lanshare: %q already exists; re-run the receiver with --overwrite", filepath.Base(outPath))
		}
		// Some filesystems refuse hard links (Android app storage: EPERM/EACCES under
		// SELinux; FAT/exFAT; a few network mounts). Claim the name with O_EXCL instead (still
		// no clobber), then rename the partial over the empty claim.
		claim, cerr := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if cerr != nil {
			if os.IsExist(cerr) {
				return fmt.Errorf("lanshare: %q already exists; re-run the receiver with --overwrite", filepath.Base(outPath))
			}
			return fmt.Errorf("lanshare: finalize %s: %w", outPath, err)
		}
		_ = claim.Close()
		if rerr := os.Rename(tmpName, outPath); rerr != nil {
			_ = os.Remove(outPath)
			return fmt.Errorf("lanshare: finalize %s: %w", outPath, rerr)
		}
		return nil
	}
	_ = os.Remove(tmpName)
	return nil
}

// listen binds either the pinned port (hard error if taken) or the first free
// port in [DefaultPort, portRangeEnd].
func listen(bind string, port int) (net.Listener, int, error) {
	if port != 0 {
		ln, err := net.Listen("tcp", net.JoinHostPort(bind, strconv.Itoa(port)))
		if err != nil {
			return nil, 0, fmt.Errorf("lanshare: port %d unavailable: %w", port, err)
		}
		return ln, boundPort(ln), nil
	}
	var lastErr error
	for p := DefaultPort; p <= portRangeEnd; p++ {
		ln, err := net.Listen("tcp", net.JoinHostPort(bind, strconv.Itoa(p)))
		if err == nil {
			return ln, boundPort(ln), nil
		}
		lastErr = err
	}
	return nil, 0, fmt.Errorf("lanshare: no free port in %d-%d: %w", DefaultPort, portRangeEnd, lastErr)
}

func boundPort(ln net.Listener) int {
	if tcp, ok := ln.Addr().(*net.TCPAddr); ok {
		return tcp.Port
	}
	return 0
}

// resolveDestDir returns the download dir (default ~/s2u), creating it 0700.
func resolveDestDir(dir string) (string, error) {
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("lanshare: resolve home: %w", err)
		}
		dir = filepath.Join(home, "s2u")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("lanshare: create %s: %w", dir, err)
	}
	return dir, nil
}

// destPath joins a sanitized base name onto the destination dir, refusing names
// that would escape it.
// winReservedNames are Windows reserved device basenames (rejected regardless of
// extension) so a sender-chosen name cannot shadow a device.
var winReservedNames = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true,
	"com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true,
	"lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

func destPath(dir, name string) (string, error) {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return "", errors.New("received an invalid file name")
	}
	// Reject explicit separators, the NTFS alternate-data-stream marker, control
	// characters, and bidirectional-override runes (extension-spoofing, e.g. an
	// RTLO turning a name into a displayed "photoexe.png" while it is ".exe").
	for _, r := range base {
		switch {
		case r == '/' || r == '\\' || r == ':':
			return "", errors.New("received file name has an illegal character")
		case r < 0x20 || r == 0x7f:
			return "", errors.New("received file name has a control character")
		case r == '\u200e' || r == '\u200f' || (r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069'):
			return "", errors.New("received file name has a text-direction override")
		}
	}
	// Windows silently strips trailing dots/spaces; strip them ourselves so the
	// on-disk name matches what the user approved, then re-validate.
	base = strings.TrimRight(base, ". ")
	if base == "" || base == "." || base == ".." {
		return "", errors.New("received an invalid file name")
	}
	stem := base
	if i := strings.IndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	if winReservedNames[strings.ToLower(stem)] {
		return "", errors.New("received a reserved file name")
	}
	out := filepath.Join(dir, base)
	if filepath.Dir(out) != filepath.Clean(dir) {
		return "", errors.New("received file name escapes the destination directory")
	}
	return out, nil
}

func parseAllowIPs(list []string) ([]net.IP, error) {
	var out []net.IP
	for _, raw := range list {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		ip := net.ParseIP(raw)
		if ip == nil {
			return nil, fmt.Errorf("lanshare: invalid --allow-ip value %q", raw)
		}
		out = append(out, ip)
	}
	return out, nil
}

func ipAllowed(ipStr string, allow []net.IP) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, a := range allow {
		if a.Equal(ip) {
			return true
		}
	}
	return false
}

func remoteIP(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return ""
	}
	return host
}
