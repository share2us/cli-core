// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Hassan Khurram

package clicore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRetireAgent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/my-agents/agt_abcdefghijklmnop/retire" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"agent_id":"agt_abcdefghijklmnop","projects":[{"project_id":"p1","accepted":true}],"tasks_cancelled":2,"sessions_removed":1}`))
	}))
	defer srv.Close()
	res, err := NewClient(srv.URL, "s2s_test").RetireAgent(context.Background(), "agt_abcdefghijklmnop")
	if err != nil || len(res.Projects) != 1 || res.TasksCancelled != 2 || res.Sessions != 1 {
		t.Fatalf("retire = %+v, %v", res, err)
	}
}

func TestIsAgentRetired(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":{"code":"agent_retired","message":"this agent was retired by its owner"}}`))
	}))
	defer srv.Close()
	err := NewClient(srv.URL, "s2s_test").RegisterAgentSession(context.Background(), AgentRegisterInput{AgentID: "agt_abcdefghijklmnop", SessionID: "s", Tool: "claude"})
	if !IsAgentRetired(err) {
		t.Fatalf("IsAgentRetired(%v) = false", err)
	}
}
