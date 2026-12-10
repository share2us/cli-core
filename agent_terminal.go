// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Hassan Khurram

package clicore

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// Device-side endpoints of the interactive terminal (ADR-059 step 4). Frames are ciphertext made
// with a TerminalSession; the API relays them and cannot read them.

// TerminalOffer is the daemon's offer for a running, owner-approved run. SessionID is chosen by the
// daemon (a random UUID) because the offer signature covers it; the API must store exactly this id.
type TerminalOffer struct {
	SessionID string `json:"session_id"`
	DaemonPub string `json:"daemon_pub"` // standard base64 of the 65-byte uncompressed P-256 point
	Signature string `json:"signature"`  // standard base64 Ed25519 signature, see SignTerminalOffer
}

// TerminalInput is one browser-to-daemon frame as the relay hands it back.
type TerminalInput struct {
	Seq uint64 `json:"seq"`
	CT  string `json:"ct"` // standard base64
}

// TerminalPoll is the daemon's view of a session: its state, the browser's public key once the owner
// opened it, and queued inputs with seq greater than the `after` cursor.
type TerminalPoll struct {
	State      string          `json:"state"` // offered | open | closed
	BrowserPub string          `json:"browser_pub,omitempty"`
	Inputs     []TerminalInput `json:"inputs"`
}

// OfferTerminal offers an interactive terminal for the approval (kind run, approved). It returns the
// session id the API stored, which the caller must check equals the one it sent.
func (c *Client) OfferTerminal(ctx context.Context, approvalID string, in TerminalOffer) (string, error) {
	var out struct {
		SessionID string `json:"session_id"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/v1/agent/approvals/"+url.PathEscape(approvalID)+"/terminal/offer", in, &out)
	return out.SessionID, err
}

// PollTerminal long-polls (waitSeconds, at most 25) for the browser key and inputs after a cursor.
// The caller's context deadline must exceed waitSeconds.
func (c *Client) PollTerminal(ctx context.Context, sessionID string, after uint64, waitSeconds int) (TerminalPoll, error) {
	if waitSeconds < 0 || waitSeconds > 25 {
		waitSeconds = 25
	}
	var out TerminalPoll
	err := c.doJSON(ctx, http.MethodGet,
		fmt.Sprintf("/v1/agent/terminals/%s/poll?after=%d&wait=%d", url.PathEscape(sessionID), after, waitSeconds), nil, &out)
	return out, err
}

// PostTerminalFrame sends one daemon-to-browser frame (at most 32 KB of ciphertext).
func (c *Client) PostTerminalFrame(ctx context.Context, sessionID string, seq uint64, ct string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agent/terminals/"+url.PathEscape(sessionID)+"/frames",
		map[string]any{"seq": seq, "ct": ct}, nil)
}

// CloseTerminal closes the session (idempotent). reason is a short machine word, never content.
func (c *Client) CloseTerminal(ctx context.Context, sessionID, reason string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agent/terminals/"+url.PathEscape(sessionID)+"/close",
		map[string]string{"reason": reason}, nil)
}
