// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Hassan Khurram

package clicore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
)

// Agent-session bridge client (ADR-036). These wrap the /v1/agent/* endpoints the
// daemon uses to register its live coding-agent sessions, receive relayed inject
// requests, and report results — and that a sender uses to inject.

// AgentSessionInfo is a session in the reachable directory.
type AgentSessionInfo struct {
	AgentID         string `json:"agent_id,omitempty"`
	SessionID       string `json:"session_id"`
	Tool            string `json:"tool"`
	Name            string `json:"name"`
	Project         string `json:"project"`
	Status          string `json:"status"`
	DeviceID        string `json:"device_id"`
	DeviceName      string `json:"device_name"`
	DevicePublicKey string `json:"device_public_key"`
	LANFingerprint  string `json:"lan_fingerprint"`
	LastSeen        string `json:"last_seen"`
	// Delivery is how the session can take a prompt now, as its daemon reports it (one of
	// the Delivery* values; "" from an older CLI).
	Delivery string `json:"delivery,omitempty"`
}

// Delivery states a daemon reports for each live session (§ZW item 2).
const (
	DeliveryLive             = "live"                // typed into the window, or a connected s2u claude
	DeliveryBackground       = "background"          // no window open: runs at once in the background
	DeliveryPaused           = "paused"              // the owner paused deliveries
	DeliveryHeldNotS2UClaude = "held_not_s2u_claude" // a Claude window not started with s2u claude
	DeliveryHeldTypingOff    = "held_typing_off"     // typing into the window is turned off
	DeliveryHeldNoTerminal   = "held_no_terminal"    // open in a window Share2Us can't type into
)

// AgentRegisterInput registers/heartbeats one live session.
type AgentRegisterInput struct {
	// AgentID is the stable identity of the agent behind this session (ADR-041
	// §1a): created by `s2u agent bind`, kept in the binding, and unchanged across
	// the session forks and recreations that rotate SessionID. Invitations into
	// another owner's project are granted against it, not against a session.
	AgentID   string `json:"agent_id,omitempty"`
	SessionID string `json:"session_id"`
	Tool      string `json:"tool"`
	Name      string `json:"name"`
	Project   string `json:"project"`
	Status    string `json:"status"`
	// LANFingerprint is this device's lanid fingerprint (64 hex, or empty), so a
	// sender can find and pin this device's agent-file receiver for a direct LAN
	// transfer. Returned in the directory as AgentSessionInfo.LANFingerprint.
	LANFingerprint string `json:"lan_fingerprint,omitempty"`
	// Delivery is how this session can take a prompt now (a Delivery* value).
	Delivery string `json:"delivery,omitempty"`
}

// AgentInjectInput submits a file+prompt for a target session. SealedPrompt (and
// SealedFileKey) are sealed to the target device's key by the caller (E2E).
type AgentInjectInput struct {
	TargetDeviceID  string `json:"target_device_id"`
	TargetSessionID string `json:"target_session_id"`
	Tool            string `json:"tool"`
	SealedPrompt    string `json:"sealed_prompt"`
	ObjectKey       string `json:"object_key,omitempty"`
	// LANFile marks a file that was staged directly over LAN (no relay object).
	// The server then derives has_file from the signed sealed key, not an object.
	LANFile       bool   `json:"lan_file,omitempty"`
	SealedFileKey string `json:"sealed_file_key,omitempty"`
	// GoalID makes this a counted hop against a goal's budget instead of an ask.
	GoalID string `json:"goal_id,omitempty"`
	// The signed envelope; required on every hop (ADR-041 §5).
	Signature string `json:"signature,omitempty"`
	IssuedAt  string `json:"issued_at,omitempty"`
	Nonce     string `json:"nonce,omitempty"`
	// ProjectID and SenderAgentID let a hop reach an agent in ANOTHER account
	// (ADR-041 §2a): both agents must be accepted members of this project, and
	// the sending agent must run on this device. SenderAgentID alone also lets a
	// same-account hop spend a project goal owned by another account.
	ProjectID     string `json:"project_id,omitempty"`
	SenderAgentID string `json:"sender_agent_id,omitempty"`
	// TargetAgentID is the agent the sender means to reach (signed, v2). The
	// server refuses the hop if the target session is not that agent.
	TargetAgentID string `json:"target_agent_id,omitempty"`
	// SenderSessionID is the agent session sending this hop, so the final state can be
	// delivered back into it (not signed: it only routes the outcome to this device).
	SenderSessionID string `json:"sender_session_id,omitempty"`
}

// AgentInjectResult is the server's response to an inject.
type AgentInjectResult struct {
	ID           string `json:"id"`
	Status       string `json:"status"` // "queued" or "pending"
	TargetStatus string `json:"target_status"`
	Busy         bool   `json:"busy"`
}

// AgentRequest is a relayed inject request delivered to (or pending on) a target
// device. The target decrypts SealedPrompt locally with its device key.
type AgentRequest struct {
	ID              string `json:"id"`
	SenderDeviceID  string `json:"sender_device_id"`
	TargetSessionID string `json:"target_session_id"`
	Tool            string `json:"tool"`
	SealedPrompt    string `json:"sealed_prompt"`
	// HasFile reports whether a file rides with this request. The storage key is
	// deliberately NOT exposed — download by request id with AgentDownloadContent.
	HasFile       bool   `json:"has_file"`
	SealedFileKey string `json:"sealed_file_key"`
	GoalID        string `json:"goal_id"`
	CreatedAt     string `json:"created_at"`
	// The signed envelope (ADR-041 §5). Empty for a hop from a sender that has no
	// signing key yet. SenderSigningPublicKey is what the SERVER says the sender's
	// key is — a receiver must trust its own pinned copy over this, and treat a
	// mismatch as the server lying.
	Signature              string `json:"signature"`
	IssuedAt               string `json:"issued_at"`
	Nonce                  string `json:"nonce"`
	SenderSigningPublicKey string `json:"sender_signing_public_key"`
	// The signed project and agents (v2), which the receiver verifies with the
	// rest of the claims. Empty for a hop that names none.
	ProjectID     string `json:"project_id,omitempty"`
	SenderAgentID string `json:"sender_agent_id,omitempty"`
	TargetAgentID string `json:"target_agent_id,omitempty"`
	// ProjectSecure: the server says the project's sharenet is Secure, so the reply must be
	// sealed or withheld (ADR-053). Not part of the signed claims; it can only add a duty.
	ProjectSecure bool `json:"project_secure,omitempty"`
	// Kind "channel" (ADR-053): an @agent mention in a sharenet project. It has no sending
	// device or signature; the server vouches for SenderLabel, and ChannelPrompt is the
	// message every project member already sees. Receivers run it under their guard and may
	// refuse channel tasks per agent.
	Kind          string `json:"kind,omitempty"`
	ChannelPrompt string `json:"channel_prompt,omitempty"`
	SenderLabel   string `json:"sender_label,omitempty"`
}

// AgentInjectState is a sender's view of a request's progress.
type AgentInjectState struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Result string `json:"result"`
	// TargetDeviceName is set for the sender only (servers before 2026-11-25 omit it).
	TargetDeviceName string `json:"target_device_name,omitempty"`
	// RFC 3339 times; empty until reached (and from servers before 2026-11-26).
	CreatedAt   string `json:"created_at,omitempty"`
	DeliveredAt string `json:"delivered_at,omitempty"`
	CompletedAt string `json:"completed_at,omitempty"`
	// ForceRequested: the target agent's owner pressed Force send on this held request; only the
	// target device's status read carries it (servers before 2026-12-08 omit it).
	ForceRequested bool `json:"force_requested,omitempty"`
}

// RegisterAgentSession advertises (or heartbeats) a live session.
func (c *Client) RegisterAgentSession(ctx context.Context, in AgentRegisterInput) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agent/sessions", in, nil)
}

// ListAgentSessions returns the reachable session directory.
func (c *Client) ListAgentSessions(ctx context.Context) ([]AgentSessionInfo, error) {
	var out struct {
		Sessions []AgentSessionInfo `json:"sessions"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/agent/sessions", nil, &out)
	return out.Sessions, err
}

// ListAgentSessionsIncludingOffline is ListAgentSessions plus sessions seen in
// the last day that have stopped heartbeating, with Status "offline". It is for
// explaining a failed lookup ("offline since ..."); an offline session is not a
// target. A server that predates this returns only the reachable sessions.
func (c *Client) ListAgentSessionsIncludingOffline(ctx context.Context) ([]AgentSessionInfo, error) {
	var out struct {
		Sessions []AgentSessionInfo `json:"sessions"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/agent/sessions?include_offline=1", nil, &out)
	return out.Sessions, err
}

// DeregisterAgentSession removes a session the daemon no longer advertises.
func (c *Client) DeregisterAgentSession(ctx context.Context, sessionID string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/agent/sessions?session_id="+url.QueryEscape(sessionID), nil, nil)
}

// AgentInject submits a file+prompt for a target session.
func (c *Client) AgentInject(ctx context.Context, in AgentInjectInput) (AgentInjectResult, error) {
	var out AgentInjectResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/agent/inject", in, &out)
	return out, err
}

// AgentInjectStatus reads a request's status/result (sender side).
func (c *Client) AgentInjectStatus(ctx context.Context, id string) (AgentInjectState, error) {
	var out AgentInjectState
	err := c.doJSON(ctx, http.MethodGet, "/v1/agent/inject/"+url.PathEscape(id), nil, &out)
	return out, err
}

// AgentLongPoll holds a request open up to waitSeconds and returns any queued
// requests for this device (target side). The caller should pass a context whose
// deadline exceeds waitSeconds.
func (c *Client) AgentLongPoll(ctx context.Context, waitSeconds int) ([]AgentRequest, error) {
	if waitSeconds <= 0 || waitSeconds > 30 {
		waitSeconds = 25
	}
	var out struct {
		Requests []AgentRequest `json:"requests"`
	}
	err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/v1/agent/requests?wait=%d", waitSeconds), nil, &out)
	return out.Requests, err
}

// AgentPending lists inject requests awaiting this device's approval (target side).
func (c *Client) AgentPending(ctx context.Context) ([]AgentRequest, error) {
	var out struct {
		Requests []AgentRequest `json:"requests"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/agent/pending", nil, &out)
	return out.Requests, err
}

// AgentAllow auto-allows a sender device to inject into this device (target side).
func (c *Client) AgentAllow(ctx context.Context, senderDeviceID string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agent/allow", map[string]string{"sender_device_id": senderDeviceID}, nil)
}

// AgentReportResult reports a request's progress/outcome (target side).
func (c *Client) AgentReportResult(ctx context.Context, id, status, result string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agent/inject/"+url.PathEscape(id)+"/result",
		map[string]string{"status": status, "result": result}, nil)
}

// AgentRequeueWaiting asks the server to put this device's "waiting" hops (held
// for an open window before a restart) back in the queue, so the next long-poll
// delivers them again. It returns how many came back.
func (c *Client) AgentRequeueWaiting(ctx context.Context) (int, error) {
	var out struct {
		Requeued int `json:"requeued"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/v1/agent/requeue-waiting", nil, &out)
	return out.Requeued, err
}

// AgentUploadContent uploads a ciphertext blob (an encrypted file for an inject)
// and returns its object key, to pass as AgentInjectInput.ObjectKey.
func (c *Client) AgentUploadContent(ctx context.Context, ciphertext []byte) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/agent/upload", bytes.NewReader(ciphertext))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := readLimitedBody(resp)
		if apiErr := decodeAPIErrorFromBody(resp, body); apiErr.Code != "" {
			return "", apiErr
		}
		return "", &APIError{Status: resp.StatusCode, Code: "upload_failed", Message: fmt.Sprintf("agent upload failed: HTTP %d", resp.StatusCode)}
	}
	var out struct {
		ObjectKey string `json:"object_key"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONResponse)).Decode(&out); err != nil {
		return "", err
	}
	return out.ObjectKey, nil
}

// AgentDownloadContent streams the ciphertext for a delivered inject request to
// dst (target side); decrypt it with the content key opened from SealedFileKey.
func (c *Client) AgentDownloadContent(ctx context.Context, id string, dst io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/agent/inject/"+url.PathEscape(id)+"/content", nil)
	if err != nil {
		return err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := readLimitedBody(resp)
		if apiErr := decodeAPIErrorFromBody(resp, body); apiErr.Code != "" {
			return apiErr
		}
		return &APIError{Status: resp.StatusCode, Code: "download_failed", Message: fmt.Sprintf("agent content failed: HTTP %d", resp.StatusCode)}
	}
	_, err = io.Copy(dst, resp.Body)
	return err
}

// AgentGrant is a standing allow held by this device.
type AgentGrant struct {
	SenderDeviceID string `json:"sender_device_id"`
	ApprovedAt     string `json:"approved_at"`
}

// AgentCancel withdraws a request this device sent that hasn't started running.
func (c *Client) AgentCancel(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agent/inject/"+url.PathEscape(id)+"/cancel", nil, nil)
}

// AgentUpdate is the final state of a request this device sent.
type AgentUpdate struct {
	ID              string `json:"id"`
	Status          string `json:"status"` // done, failed, rejected or cancelled
	Result          string `json:"result"`
	TargetSessionID string `json:"target_session_id"`
	Tool            string `json:"tool"`
	SenderSessionID string `json:"sender_session_id,omitempty"`
	CompletedAt     string `json:"completed_at"`
}

// AgentUpdates returns, once each, the final states of requests this device sent (the
// server marks them delivered).
func (c *Client) AgentUpdates(ctx context.Context) ([]AgentUpdate, error) {
	var out struct {
		Updates []AgentUpdate `json:"updates"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/agent/updates", nil, &out)
	return out.Updates, err
}

// AgentApproveOnce approves a single pending request WITHOUT granting the sender
// standing access (target side).
func (c *Client) AgentApproveOnce(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agent/inject/"+url.PathEscape(id)+"/approve", nil, nil)
}

// AgentRevoke withdraws a sender device's standing access to this device.
func (c *Client) AgentRevoke(ctx context.Context, senderDeviceID string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agent/revoke", map[string]string{"sender_device_id": senderDeviceID}, nil)
}

// AgentAllowed lists the sender devices this device currently grants standing
// access to.
func (c *Client) AgentAllowed(ctx context.Context) ([]AgentGrant, error) {
	var out struct {
		Grants []AgentGrant `json:"grants"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/agent/allowed", nil, &out)
	return out.Grants, err
}

// --- Goals (ADR-041 §4) ---

// Goal is a unit of autonomous work: what is being attempted, how it is known to
// be finished, and what it may spend. Hops belong to one; an ask does not.
type Goal struct {
	ID         string `json:"id"`
	Project    string `json:"project"`
	Objective  string `json:"objective"`
	Acceptance string `json:"acceptance"`
	Branch     string `json:"branch"`
	State      string `json:"state"`
	HopCap     int32  `json:"hop_cap"`
	// HopsUsed is -1 in a listing: counting per goal would be one query each, so
	// only the single-goal read carries it.
	HopsUsed       int64  `json:"hops_used"`
	ExpiresAt      string `json:"expires_at"`
	RiskCeiling    int16  `json:"risk_ceiling"`
	CreatedByAgent string `json:"created_by_agent"`
	CreatedAt      string `json:"created_at"`
	Live           bool   `json:"live"`
	CloseReason    string `json:"close_reason,omitempty"`
	CloseEvidence  string `json:"close_evidence,omitempty"`
	ClosedAt       string `json:"closed_at,omitempty"`
}

// NewGoal opens a goal. Both ceilings are required by the server, deliberately:
// a goal with no budget is unbounded work, so there is no default to fall back on.
type NewGoal struct {
	Project     string `json:"project"`
	Objective   string `json:"objective"`
	Acceptance  string `json:"acceptance,omitempty"`
	Branch      string `json:"branch,omitempty"`
	HopCap      int32  `json:"hop_cap"`
	TimeCapSecs int64  `json:"time_cap_seconds"`
	RiskCeiling int16  `json:"risk_ceiling,omitempty"`
	// CreatedByAgent names the agent session when an agent opens a sub-goal; the
	// human is taken from the authenticated session, never from here.
	CreatedByAgent string `json:"created_by_agent,omitempty"`
}

// CreateGoal opens a goal for this account.
func (c *Client) CreateGoal(ctx context.Context, in NewGoal) (Goal, error) {
	var out Goal
	err := c.doJSON(ctx, http.MethodPost, "/v1/agent/goals", in, &out)
	return out, err
}

// ListGoals returns this account's goals, newest first.
func (c *Client) ListGoals(ctx context.Context, liveOnly bool, limit int) ([]Goal, error) {
	path := "/v1/agent/goals?limit=" + strconv.Itoa(limit)
	if liveOnly {
		path += "&live=true"
	}
	var out struct {
		Goals []Goal `json:"goals"`
	}
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out.Goals, err
}

// GetGoal reads one goal, including how much of its budget is spent.
func (c *Client) GetGoal(ctx context.Context, id string) (Goal, error) {
	var out Goal
	err := c.doJSON(ctx, http.MethodGet, "/v1/agent/goals/"+url.PathEscape(id), nil, &out)
	return out, err
}

// CloseGoal ends a goal. Completing one requires evidence — the command that was
// run and its output — because a completion is a claim about the world; failing
// and cancelling are outcomes anyone may report.
func (c *Client) CloseGoal(ctx context.Context, id, state, reason, evidence string) (Goal, error) {
	body := map[string]string{"state": state, "reason": reason, "evidence": evidence}
	var out Goal
	err := c.doJSON(ctx, http.MethodPost, "/v1/agent/goals/"+url.PathEscape(id)+"/close", body, &out)
	return out, err
}

// SetGoalState records that a goal is waiting for a human, or running again.
// Terminal states go through CloseGoal, which demands evidence.
func (c *Client) SetGoalState(ctx context.Context, id, state string) (Goal, error) {
	var out Goal
	err := c.doJSON(ctx, http.MethodPost, "/v1/agent/goals/"+url.PathEscape(id)+"/state",
		map[string]string{"state": state}, &out)
	return out, err
}

// RegisterSigningKey records this device's Ed25519 signing key with the server.
// Write-once on the server: the same key again is fine, a different key is refused.
func (c *Client) RegisterSigningKey(ctx context.Context, publicKey string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agent/signing-key", map[string]string{"public_key": publicKey}, nil)
}

// AgentRetireResult says what retiring an agent changed (§ZS).
type AgentRetireResult struct {
	AgentID  string `json:"agent_id"`
	Projects []struct {
		ProjectID string `json:"project_id"`
		Accepted  bool   `json:"accepted"`
	} `json:"projects"`
	JoinRequests   int64 `json:"join_requests_expired"`
	TasksCancelled int64 `json:"tasks_cancelled"`
	GrantsRevoked  int64 `json:"grants_revoked"`
	Approvals      int64 `json:"approvals_expired"`
	Sessions       int64 `json:"sessions_removed"`
}

// RetireAgent retires one of the caller's agents for good: it leaves every project of every
// sharenet, its unfinished tasks are cancelled and the server refuses its id from now on.
func (c *Client) RetireAgent(ctx context.Context, agentID string) (AgentRetireResult, error) {
	var out AgentRetireResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/my-agents/"+url.PathEscape(agentID)+"/retire", nil, &out)
	return out, err
}

// IsAgentRetired reports the server's refusal of an agent id its owner retired.
func IsAgentRetired(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Code == "agent_retired"
}
