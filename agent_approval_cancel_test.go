// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Hassan Khurram

package clicore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCancelApproval(t *testing.T) {
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.EscapedPath() != "/v1/agent/approvals/a%2Fb/cancel" {
			t.Errorf("request = %s %s", r.Method, r.URL.EscapedPath())
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status != http.StatusNoContent {
			_, _ = w.Write([]byte(`{"error":{"code":"not_pending","message":"this request is not waiting for an answer"}}`))
		}
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "s2s_test")
	if err := c.CancelApproval(context.Background(), "a/b"); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	status = http.StatusConflict
	if err := c.CancelApproval(context.Background(), "a/b"); err == nil {
		t.Fatal("a request that is not pending was reported as cancelled")
	}
}
