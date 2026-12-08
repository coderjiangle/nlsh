package executor

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// TestOSClipboard verifies platform utility selection and explicit error reporting.
func TestOSClipboard(t *testing.T) {
	tests := []struct {
		name     string
		goos     string
		env      map[string]string
		bins     map[string]bool
		runErr   error
		wantBin  string
		wantArgs []string
		wantErr  string
	}{
		{
			name:     "linux wayland prefers wl-copy",
			goos:     "linux",
			env:      map[string]string{"WAYLAND_DISPLAY": "wayland-0"},
			bins:     map[string]bool{"wl-copy": true, "xclip": true},
			wantBin:  "wl-copy",
			wantArgs: nil,
		},
		{
			name:     "linux X11 prefers xclip",
			goos:     "linux",
			env:      map[string]string{"DISPLAY": ":0"},
			bins:     map[string]bool{"xclip": true},
			wantBin:  "xclip",
			wantArgs: []string{"-selection", "clipboard"},
		},
		{
			name:    "linux without display session reports clear error",
			goos:    "linux",
			env:     map[string]string{},
			bins:    map[string]bool{"xclip": true},
			wantErr: "neither WAYLAND_DISPLAY nor DISPLAY is set",
		},
		{
			name:    "missing X11 clipboard utility reports only X11 candidates",
			goos:    "linux",
			env:     map[string]string{"DISPLAY": ":0"},
			bins:    map[string]bool{},
			wantErr: "none of [xclip, xsel] found in PATH",
		},
		{
			name:    "missing Wayland clipboard utility reports only Wayland candidate",
			goos:    "linux",
			env:     map[string]string{"WAYLAND_DISPLAY": "wayland-0"},
			bins:    map[string]bool{"xclip": true},
			wantErr: "none of [wl-copy] found in PATH",
		},
		{
			name:     "linux dual Wayland and X11 session falls back to xclip when wl-copy is absent",
			goos:     "linux",
			env:      map[string]string{"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0"},
			bins:     map[string]bool{"xclip": true},
			wantBin:  "xclip",
			wantArgs: []string{"-selection", "clipboard"},
		},
		{
			name:    "clipboard tool failure is propagated",
			goos:    "darwin",
			bins:    map[string]bool{"pbcopy": true},
			runErr:  errors.New("exit status 1"),
			wantErr: "clipboard copy failed (pbcopy)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotBin string
			var gotArgs []string
			var gotText string

			clip := &OSClipboard{
				goos: tt.goos,
				getenv: func(k string) string {
					return tt.env[k]
				},
				lookPath: func(name string) (string, error) {
					if tt.bins[name] {
						return "/usr/bin/" + name, nil
					}
					return "", errors.New("not found")
				},
				runCopy: func(_ context.Context, bin string, args []string, text string) error {
					gotBin = bin
					gotArgs = args
					gotText = text
					return tt.runErr
				},
			}

			err := clip.Copy(context.Background(), "echo ok")
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Copy() error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Copy() error = %v", err)
			}
			if gotBin != tt.wantBin || !reflect.DeepEqual(gotArgs, tt.wantArgs) || gotText != "echo ok" {
				t.Fatalf("got (%q, %v, %q), want (%q, %v, %q)", gotBin, gotArgs, gotText, tt.wantBin, tt.wantArgs, "echo ok")
			}
		})
	}
}
