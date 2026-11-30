// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Hassan Khurram

package clicore

import (
	"context"
	"net/http"
	"net/url"
)

// Agents working across accounts inside a sharenet project (ADR-041 §2a).
//
// A host invites a specific agent into a project; the agent's owner accepts;
// from then on the project's member agents can reach each other, and nothing
// else of each other's accounts.

// ProjectAgentAddress is where a project's member agent can be reached: the
// session to target and the device key to seal the prompt to.
type ProjectAgentAddress struct {
	AgentID         string `json:"agent_id"`
	Function        string `json:"function"`
	SessionID       string `json:"session_id"`
	Tool            string `json:"tool"`
	Status          string `json:"status"`
	DeviceID        string `json:"device_id"`
	DevicePublicKey string `json:"device_public_key"`
	LastSeen        string `json:"last_seen"`
	// Yours marks this account's own agents.
	Yours bool `json:"yours"`
	// Delivery is how the session can take a prompt now (a Delivery* value).
	Delivery string `json:"delivery,omitempty"`
}

// ListProjectAgents returns the reachable member agents of a project. Only a
// device that runs a member agent of the project may ask.
func (c *Client) ListProjectAgents(ctx context.Context, projectID string) ([]ProjectAgentAddress, error) {
	var out struct {
		Agents []ProjectAgentAddress `json:"agents"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/agent/projects/"+url.PathEscape(projectID)+"/agents", nil, &out)
	return out.Agents, err
}

// ListProjectAgentsIncludingOffline is ListProjectAgents plus member agents seen
// in the last day that have stopped heartbeating, with Status "offline" (see
// ListAgentSessionsIncludingOffline).
func (c *Client) ListProjectAgentsIncludingOffline(ctx context.Context, projectID string) ([]ProjectAgentAddress, error) {
	var out struct {
		Agents []ProjectAgentAddress `json:"agents"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/agent/projects/"+url.PathEscape(projectID)+"/agents?include_offline=1", nil, &out)
	return out.Agents, err
}

// AgentInvite is an invitation for one of this account's agents to join a
// project, or (Pending false) a membership it already holds.
type AgentInvite struct {
	ID           string `json:"id"`
	AgentID      string `json:"agent_id"`
	Function     string `json:"function"`
	Pending      bool   `json:"pending"`
	InvitedAt    string `json:"invited_at"`
	AcceptedAt   string `json:"accepted_at,omitempty"`
	ProjectID    string `json:"project_id"`
	ProjectName  string `json:"project_name"`
	SharenetID   string `json:"sharenet_id"`
	SharenetName string `json:"sharenet_name"`
}

// ListAgentInvites returns invitations addressed to the signed-in account's
// email and the memberships its agents already hold.
func (c *Client) ListAgentInvites(ctx context.Context) ([]AgentInvite, error) {
	var out struct {
		Invites []AgentInvite `json:"agent_invites"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/agent-invites", nil, &out)
	return out.Invites, err
}

// AcceptAgentInvite admits the invited agent into the project.
func (c *Client) AcceptAgentInvite(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agent-invites/"+url.PathEscape(id)+"/accept", nil, nil)
}

// DeclineAgentInvite refuses the invitation.
func (c *Client) DeclineAgentInvite(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agent-invites/"+url.PathEscape(id)+"/decline", nil, nil)
}

// WithdrawAgent removes one of this account's agents from a project it joined.
// membershipID is the invitation's id.
func (c *Client) WithdrawAgent(ctx context.Context, projectID, membershipID string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/projects/"+url.PathEscape(projectID)+"/agents/"+url.PathEscape(membershipID), nil, nil)
}

// AgentJoinResult is what redeeming a join code did (phase-7 §10).
type AgentJoinResult struct {
	// Status is "pending" (a host must approve in the portal) or "admitted".
	Status       string `json:"status"`
	ProjectID    string `json:"project_id,omitempty"`
	RequestID    string `json:"request_id,omitempty"`
	ProjectName  string `json:"project_name"`
	SharenetName string `json:"sharenet_name"`
	// AgentName is what the agent is called in the project (the picked name, numbered when
	// taken, or the default <Project><Tool>). Empty from servers before 2026-11-30.
	AgentName string `json:"agent_name,omitempty"`
}

// AgentJoin redeems a join code for the agent agentID, which must be registered
// on this device. It files a join request that a host approves in the portal.
func (c *Client) AgentJoin(ctx context.Context, code, agentID string) (AgentJoinResult, error) {
	return c.AgentJoinNamed(ctx, code, agentID, "")
}

// AgentJoinNamed is AgentJoin with the name the agent should go by in the project (optional;
// at most 40 characters). Empty keeps the code's name, or the default <Project><Tool>.
func (c *Client) AgentJoinNamed(ctx context.Context, code, agentID, name string) (AgentJoinResult, error) {
	var out AgentJoinResult
	body := map[string]string{"code": code, "agent_id": agentID}
	if name != "" {
		body["name"] = name
	}
	err := c.doJSON(ctx, http.MethodPost, "/v1/agent/join", body, &out)
	return out, err
}
