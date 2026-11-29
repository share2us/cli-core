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

func TestRequestAndPollConsent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agent/consents":
			var in ConsentRequest
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Summary != "Add a rule" || len(in.Commands) != 1 || in.AgentID != "agt_x" {
				t.Errorf("body = %+v %v", in, err)
			}
			_, _ = w.Write([]byte(`{"id":"c1","url":"https://portal.example/approvals/c1/","created":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agent/consents/c1":
			_, _ = w.Write([]byte(`{"id":"c1","kind":"consent","status":"approved","note":"go ahead"}`))
		default:
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "s2s_test")
	id, u, created, err := c.RequestConsent(context.Background(), ConsentRequest{AgentID: "agt_x", Summary: "Add a rule", Commands: []string{"tailscale set "}})
	if err != nil || id != "c1" || !created || u == "" {
		t.Fatalf("request = %q %q %v %v", id, u, created, err)
	}
	st, err := c.GetConsent(context.Background(), "c1")
	if err != nil || st.Status != "approved" || st.Kind != "consent" || st.Note != "go ahead" {
		t.Fatalf("poll = %+v %v", st, err)
	}
}
