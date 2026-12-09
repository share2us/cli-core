// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Hassan Khurram

package clicore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProjectAgentCalls(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/v1/agent/projects/p-1/agents":
			_ = json.NewEncoder(w).Encode(map[string]any{"agents": []map[string]any{{
				"agent_id": "agt_x", "session_id": "s1", "device_id": "d1", "device_public_key": "pk", "yours": true,
			}}})
		case "/v1/agent-invites":
			_ = json.NewEncoder(w).Encode(map[string]any{"agent_invites": []map[string]any{{
				"id": "inv-1", "agent_id": "agt_x", "pending": true, "project_name": "Checkout",
			}}})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "s2s_devtoken")
	ctx := context.Background()

	agents, err := c.ListProjectAgents(ctx, "p-1")
	if err != nil || len(agents) != 1 || agents[0].DevicePublicKey != "pk" || !agents[0].Yours {
		t.Fatalf("ListProjectAgents = %+v, %v", agents, err)
	}
	invites, err := c.ListAgentInvites(ctx)
	if err != nil || len(invites) != 1 || !invites[0].Pending || invites[0].ProjectName != "Checkout" {
		t.Fatalf("ListAgentInvites = %+v, %v", invites, err)
	}
	if err := c.AcceptAgentInvite(ctx, "inv-1"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeclineAgentInvite(ctx, "inv-2"); err != nil {
		t.Fatal(err)
	}
	if err := c.WithdrawAgent(ctx, "p-1", "inv-1"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"GET /v1/agent/projects/p-1/agents", "GET /v1/agent-invites",
		"POST /v1/agent-invites/inv-1/accept", "POST /v1/agent-invites/inv-2/decline",
		"DELETE /v1/projects/p-1/agents/inv-1",
	}
	if len(seen) != len(want) {
		t.Fatalf("calls = %v", seen)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("call %d = %q, want %q", i, seen[i], want[i])
		}
	}
}

// The new fields are omitted when empty, so a same-account hop's body is
// unchanged for older servers.
func TestInjectInputOmitsEmptyProjectFields(t *testing.T) {
	raw, _ := json.Marshal(AgentInjectInput{TargetDeviceID: "d", TargetSessionID: "s", Tool: "claude", SealedPrompt: "x"})
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if _, ok := m["project_id"]; ok {
		t.Fatalf("empty project_id serialized: %s", raw)
	}
	if _, ok := m["sender_agent_id"]; ok {
		t.Fatalf("empty sender_agent_id serialized: %s", raw)
	}
}

func TestAgentJoin(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/agent/join" {
			t.Errorf("call %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "pending", "project_name": "Checkout", "sharenet_name": "Team"})
	}))
	defer srv.Close()
	res, err := NewClient(srv.URL, "s2s_devtoken").AgentJoin(context.Background(), "S2U-AAAA-BBBB-CCCC", "agt_x")
	if err != nil || res.Status != "pending" || res.ProjectName != "Checkout" {
		t.Fatalf("AgentJoin = %+v, %v", res, err)
	}
	if got["code"] != "S2U-AAAA-BBBB-CCCC" || got["agent_id"] != "agt_x" {
		t.Fatalf("body = %v", got)
	}
}

func TestAgentJoinNamed(t *testing.T) {
	var body map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = nil
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]any{"project_name": "Checkout", "agent_name": "Builder 2"})
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "s2s_devtoken")
	res, err := c.AgentJoinNamed(context.Background(), "S2U-AAAA", "agt_x", "Builder")
	if err != nil || res.AgentName != "Builder 2" || body["name"] != "Builder" {
		t.Fatalf("AgentJoinNamed = %+v, %v, body %v", res, err, body)
	}
	if _, err := c.AgentJoinNamed(context.Background(), "S2U-AAAA", "agt_x", ""); err != nil {
		t.Fatal(err)
	}
	if _, ok := body["name"]; ok {
		t.Fatalf("empty name must be omitted, got %v", body)
	}
}
