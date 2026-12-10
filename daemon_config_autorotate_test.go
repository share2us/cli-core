// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Hassan Khurram

package clicore

import "testing"

func TestDaemonSettingsAutoRotateKeys(t *testing.T) {
	off := false
	on := true
	cases := []struct {
		name string
		cfg  Config
		want bool
	}{
		{"no daemon section defaults on", Config{}, true},
		{"unset defaults on", Config{Daemon: &DaemonConfig{}}, true},
		{"explicit off", Config{Daemon: &DaemonConfig{AutoRotateKeys: &off}}, false},
		{"explicit on", Config{Daemon: &DaemonConfig{AutoRotateKeys: &on}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.DaemonSettings().AutoRotateKeys; got != tc.want {
				t.Fatalf("AutoRotateKeys = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDaemonSettingsOwnerTerminalDefaultsOffAndRoundTrips(t *testing.T) {
	off, on := false, true
	for name, tc := range map[string]struct {
		cfg  Config
		want bool
	}{
		"no daemon section": {Config{}, false},
		"unset":             {Config{Daemon: &DaemonConfig{}}, false},
		"explicit on":       {Config{Daemon: &DaemonConfig{OwnerTerminal: &on}}, true},
		"explicit off":      {Config{Daemon: &DaemonConfig{OwnerTerminal: &off}}, false},
	} {
		if got := tc.cfg.DaemonSettings().OwnerTerminal; got != tc.want {
			t.Errorf("%s: OwnerTerminal = %v, want %v", name, got, tc.want)
		}
	}
	path := t.TempDir() + "/config.json"
	if err := SaveConfigAt(path, Config{Daemon: &DaemonConfig{OwnerTerminal: &on}}); err != nil {
		t.Fatal(err)
	}
	got, err := LoadConfigAt(path)
	if err != nil || !got.DaemonSettings().OwnerTerminal {
		t.Fatalf("round trip: %v %+v", err, got.Daemon)
	}
}
