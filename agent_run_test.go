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

func TestRequestRunPostsToRunsAndPollsWithGetConsent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agent/runs":
			var in map[string]any
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Errorf("decode: %v", err)
			}
			if in["command"] != "ls -la" || in["agent_id"] != "agt_x" || in["reason"] != "see files" || in["expires_minutes"] != float64(30) {
				t.Errorf("body = %+v", in)
			}
			_, _ = w.Write([]byte(`{"id":"r1","url":"https://portal.example/approvals/r1/","created":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agent/consents/r1":
			_, _ = w.Write([]byte(`{"id":"r1","kind":"run","status":"approved"}`))
		default:
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "s2s_test")
	id, u, created, err := c.RequestRun(context.Background(), RunRequest{AgentID: "agt_x", Command: "ls -la", Reason: "see files", ExpiresMinutes: 30})
	if err != nil || id != "r1" || !created || u == "" {
		t.Fatalf("request = %q %q %v %v", id, u, created, err)
	}
	st, err := c.GetConsent(context.Background(), "r1")
	if err != nil || st.Status != "approved" || st.Kind != "run" {
		t.Fatalf("poll = %+v %v", st, err)
	}
}

func TestRequestRunSurfacesAPIRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"terminal_not_in_plan","message":"not in plan"}}`))
	}))
	defer srv.Close()
	_, _, _, err := NewClient(srv.URL, "s2s_test").RequestRun(context.Background(), RunRequest{AgentID: "a", Command: "x"})
	if err == nil {
		t.Fatal("expected an error")
	}
}
