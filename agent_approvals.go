// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Hassan Khurram

package clicore

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Owner approvals for agent actions the target's guard refused (ADR-052). The device that
// runs the agent files a request and polls it; the owner decides in the portal. Grants are
// what an approval leaves behind for one agent.

type ApprovalRequest struct {
	AgentID     string `json:"agent_id"`
	SessionID   string `json:"session_id,omitempty"`
	RequestID   string `json:"request_id,omitempty"`
	SenderLabel string `json:"sender_label,omitempty"`
	Tool        string `json:"tool"`
	// DisplayText is what the owner sees: the command with secrets hidden. The exact
	// command stays on the device; CommandHash identifies it.
	DisplayText string `json:"display_text"`
	CommandHash string `json:"command_hash"`
	Reason      string `json:"reason,omitempty"`
}

type ApprovalState struct {
	ID        string `json:"id"`
	Kind      string `json:"kind,omitempty"` // action | consent | run
	Status    string `json:"status"`         // pending | approved | denied | expired
	Scope     string `json:"scope,omitempty"`
	Minutes   int    `json:"minutes,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	Consumed  bool   `json:"consumed"`
	Continued bool   `json:"continued"`
	// Note: what the owner wrote with the decision, for the agent (may be empty).
	Note string `json:"note,omitempty"`
	// RunMode: for kind=run, how the owner chose to run it: "inline" (typed into
	// the agent's window) or "terminal" (its own pane). Empty means inline.
	RunMode string `json:"run_mode,omitempty"`
}

// Run modes for an approved run request.
const (
	RunModeInline   = "inline"
	RunModeTerminal = "terminal"
)

// EffectiveRunMode normalizes RunMode: anything other than "terminal" is
// inline (fail to the old, non-interactive behaviour).
func (s ApprovalState) EffectiveRunMode() string {
	if s.RunMode == RunModeTerminal {
		return RunModeTerminal
	}
	return RunModeInline
}

type ActionGrant struct {
	ID          string     `json:"id"`
	AgentID     string     `json:"agent_id"`
	Scope       string     `json:"scope"` // command | all
	CommandHash string     `json:"command_hash,omitempty"`
	Pattern     string     `json:"pattern,omitempty"`
	DisplayText string     `json:"display_text,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

// CreateApproval files a request (an identical pending one is returned instead).
func (c *Client) CreateApproval(ctx context.Context, in ApprovalRequest) (id, pageURL string, created bool, err error) {
	var out struct {
		ID      string `json:"id"`
		URL     string `json:"url"`
		Created bool   `json:"created"`
	}
	err = c.doJSON(ctx, http.MethodPost, "/v1/agent/approvals", in, &out)
	return out.ID, out.URL, out.Created, err
}

func (c *Client) GetApproval(ctx context.Context, id string) (ApprovalState, error) {
	var out ApprovalState
	err := c.doJSON(ctx, http.MethodGet, "/v1/agent/approvals/"+url.PathEscape(id), nil, &out)
	return out, err
}

// ConsumeApproval uses a once-approval (it can be used one time only).
func (c *Client) ConsumeApproval(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agent/approvals/"+url.PathEscape(id)+"/consume", nil, nil)
}

// CancelApproval withdraws this device's own pending request (an approval, consent or run) that its agent no longer
// needs, so a later ask for the same action files a new request instead of joining a stale one. An error is returned
// when it was not pending any more (409), is not this device's, or the server is older and has no such route.
func (c *Client) CancelApproval(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agent/approvals/"+url.PathEscape(id)+"/cancel", nil, nil)
}

// ContinueApproval reopens the finished hop of a late approval (once), so the agent's next
// result reaches the sender.
func (c *Client) ContinueApproval(ctx context.Context, id string) (requestID string, err error) {
	var out struct {
		RequestID string `json:"request_id"`
	}
	err = c.doJSON(ctx, http.MethodPost, "/v1/agent/approvals/"+url.PathEscape(id)+"/continue", nil, &out)
	return out.RequestID, err
}

func (c *Client) ListActionGrants(ctx context.Context) ([]ActionGrant, error) {
	var out struct {
		Grants []ActionGrant `json:"grants"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/agent/grants", nil, &out)
	return out.Grants, err
}

func (c *Client) RevokeActionGrant(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/agent/grants/"+url.PathEscape(id), nil, nil)
}

// ConsentRequest is an agent asking its owner for an OK itself (ADR-055). Approving it also
// grants Commands (prefixes) to that agent for an hour. The device fills AgentID, SessionID,
// RequestID and SenderLabel from the session the agent runs in.
type ConsentRequest struct {
	AgentID        string   `json:"agent_id"`
	SessionID      string   `json:"session_id,omitempty"`
	RequestID      string   `json:"request_id,omitempty"`
	SenderLabel    string   `json:"sender_label,omitempty"`
	Summary        string   `json:"summary"`
	Details        string   `json:"details,omitempty"`
	Commands       []string `json:"commands,omitempty"`
	ExpiresMinutes int      `json:"expires_minutes,omitempty"`
	// AutoApproveMode asks the owner to let this agent run any command without asking: "timed"
	// (with AutoApproveMinutes) or "always". Applied only if the owner approves; the server words
	// what the owner reads.
	AutoApproveMode    string `json:"auto_approve_mode,omitempty"`
	AutoApproveMinutes int    `json:"auto_approve_minutes,omitempty"`
}

// RequestConsent files a consent request (an identical pending one is returned instead).
func (c *Client) RequestConsent(ctx context.Context, in ConsentRequest) (id, pageURL string, created bool, err error) {
	var out struct {
		ID      string `json:"id"`
		URL     string `json:"url"`
		Created bool   `json:"created"`
	}
	err = c.doJSON(ctx, http.MethodPost, "/v1/agent/consents", in, &out)
	return out.ID, out.URL, out.Created, err
}

// GetConsent polls a consent request: pending | approved | denied | expired.
func (c *Client) GetConsent(ctx context.Context, id string) (ApprovalState, error) {
	var out ApprovalState
	err := c.doJSON(ctx, http.MethodGet, "/v1/agent/consents/"+url.PathEscape(id), nil, &out)
	return out, err
}

// RunRequest is an agent suggesting one shell command for its owner to run in the agent's own
// session (ADR-059). Command is one line (1-500 characters, no NUL, CR or LF). The API shows
// the owner a masked copy and keeps only its hash; the exact command stays on the device.
// Approving it grants nothing: it is a one-time "run this".
type RunRequest struct {
	AgentID        string `json:"agent_id"`
	SessionID      string `json:"session_id,omitempty"`
	RequestID      string `json:"request_id,omitempty"`
	SenderLabel    string `json:"sender_label,omitempty"`
	Command        string `json:"command"`
	Reason         string `json:"reason,omitempty"`
	ExpiresMinutes int    `json:"expires_minutes,omitempty"`
}

// RequestRun files a run suggestion (an identical pending one is returned instead). Its status
// is read with GetConsent.
func (c *Client) RequestRun(ctx context.Context, in RunRequest) (id, pageURL string, created bool, err error) {
	var out struct {
		ID      string `json:"id"`
		URL     string `json:"url"`
		Created bool   `json:"created"`
	}
	err = c.doJSON(ctx, http.MethodPost, "/v1/agent/runs", in, &out)
	return out.ID, out.URL, out.Created, err
}
