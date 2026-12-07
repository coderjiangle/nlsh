package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func strPtr(v string) *string { return &v }
func boolPtr(v bool) *bool    { return &v }

// TestResolvePath verifies XDG_CONFIG_HOME precedence and home directory fallback.
func TestResolvePath(t *testing.T) {
	xdgDir := t.TempDir()
	homeDir := t.TempDir()

	tests := []struct {
		name    string
		xdg     string
		wantDir string
	}{
		{
			name:    "uses XDG_CONFIG_HOME when set",
			xdg:     xdgDir,
			wantDir: filepath.Join(xdgDir, "nlsh", "config.yaml"),
		},
		{
			name:    "falls back to ~/.config when XDG_CONFIG_HOME is empty",
			xdg:     "   ",
			wantDir: filepath.Join(homeDir, ".config", "nlsh", "config.yaml"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(envXDGConfigHome, tt.xdg)
			t.Setenv("HOME", homeDir)
			t.Setenv("USERPROFILE", homeDir)

			got, err := ResolvePath()
			if err != nil {
				t.Fatalf("ResolvePath() error = %v", err)
			}
			if got != tt.wantDir {
				t.Fatalf("ResolvePath() = %q, want %q", got, tt.wantDir)
			}
		})
	}
}

// TestLoad verifies layered precedence, defaults, explicit overrides, and error handling.
func TestLoad(t *testing.T) {
	const secretKey = "sk-test-secret-value-do-not-leak"

	tests := []struct {
		name       string
		yamlBody   string
		makeDir    bool
		env        map[string]string
		overrides  Overrides
		cancelCtx  bool
		want       Config
		wantErr    string
		forbidText string
	}{
		{
			name: "missing config file uses env and defaults",
			env: map[string]string{
				envAPIKey: secretKey,
			},
			want: Config{
				APIKey:  secretKey,
				BaseURL: DefaultBaseURL,
				Model:   DefaultModel,
				DryRun:  false,
			},
		},
		{
			name: "config file values applied and defaults fill unset fields",
			yamlBody: `
api_key: ` + secretKey + `
dry_run: true
`,
			want: Config{
				APIKey:  secretKey,
				BaseURL: DefaultBaseURL,
				Model:   DefaultModel,
				DryRun:  true,
			},
		},
		{
			name: "env overrides config file and CLI overrides env",
			yamlBody: `
api_key: sk-file
base_url: https://file.example/v1/
model: file-model
dry_run: true
`,
			env: map[string]string{
				envAPIKey:  secretKey,
				envBaseURL: "https://env.example/v1/",
				envModel:   "env-model",
			},
			overrides: Overrides{
				Model: strPtr("cli-model"),
			},
			want: Config{
				APIKey:  secretKey,
				BaseURL: "https://env.example/v1",
				Model:   "cli-model",
				DryRun:  true,
			},
		},
		{
			name: "explicit false dry-run overrides config file true",
			yamlBody: `
api_key: ` + secretKey + `
dry_run: true
`,
			overrides: Overrides{
				DryRun: boolPtr(false),
			},
			want: Config{
				APIKey:  secretKey,
				BaseURL: DefaultBaseURL,
				Model:   DefaultModel,
				DryRun:  false,
			},
		},
		{
			name: "unset CLI pointers do not overwrite config file",
			yamlBody: `
api_key: ` + secretKey + `
base_url: https://custom.example/v1
model: custom-model
dry_run: true
`,
			overrides: Overrides{},
			want: Config{
				APIKey:  secretKey,
				BaseURL: "https://custom.example/v1",
				Model:   "custom-model",
				DryRun:  true,
			},
		},
		{
			name: "explicit empty CLI model overrides env and fails validation",
			env: map[string]string{
				envAPIKey: secretKey,
				envModel:  "env-model",
			},
			overrides: Overrides{
				Model: strPtr(""),
			},
			wantErr:    "invalid model",
			forbidText: secretKey,
		},
		{
			name: "explicit empty CLI base URL overrides config and fails validation",
			yamlBody: `
api_key: ` + secretKey + `
base_url: https://file.example/v1
`,
			overrides: Overrides{
				BaseURL: strPtr(""),
			},
			wantErr:    "invalid base URL",
			forbidText: secretKey,
		},
		{
			name: "comments-only config file is valid when env provides API key",
			yamlBody: `
# empty config
`,
			env: map[string]string{
				envAPIKey: secretKey,
			},
			want: Config{
				APIKey:  secretKey,
				BaseURL: DefaultBaseURL,
				Model:   DefaultModel,
			},
		},
		{
			name:    "missing API key returns validation error",
			wantErr: "missing API key",
		},
		{
			name: "invalid base URL returns error without leaking API key",
			env: map[string]string{
				envAPIKey:  secretKey,
				envBaseURL: ":invalid-url",
			},
			wantErr:    "invalid base URL",
			forbidText: secretKey,
		},
		{
			name: "unsupported base URL scheme rejected",
			env: map[string]string{
				envAPIKey:  secretKey,
				envBaseURL: "ftp://example.com/v1",
			},
			wantErr:    "invalid base URL scheme",
			forbidText: secretKey,
		},
		{
			name: "base URL without host rejected",
			env: map[string]string{
				envAPIKey:  secretKey,
				envBaseURL: "https:///v1",
			},
			wantErr:    "host must not be empty",
			forbidText: secretKey,
		},
		{
			name:     "corrupted YAML fails",
			yamlBody: "api_key: [unterminated",
			wantErr:  "parse config file",
		},
		{
			name:     "unknown YAML field fails",
			yamlBody: "apikey: " + secretKey + "\n",
			wantErr:  "parse config file",
		},
		{
			name:     "extra YAML document fails",
			yamlBody: "api_key: " + secretKey + "\n---\nmodel: other\n",
			wantErr:  "unexpected extra YAML document",
		},
		{
			name:    "config path as directory fails",
			makeDir: true,
			wantErr: "read config file",
		},
		{
			name: "cancelled context fails before reading config",
			env: map[string]string{
				envAPIKey: secretKey,
			},
			cancelCtx: true,
			wantErr:   context.Canceled.Error(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			xdg := t.TempDir()
			t.Setenv(envXDGConfigHome, xdg)
			t.Setenv(envAPIKey, "")
			t.Setenv(envBaseURL, "")
			t.Setenv(envModel, "")
			for k, v := range tt.env {
				t.Setenv(k, v)
			}

			cfgDir := filepath.Join(xdg, "nlsh")
			cfgPath := filepath.Join(cfgDir, "config.yaml")
			if tt.makeDir {
				if err := os.MkdirAll(cfgPath, 0o755); err != nil {
					t.Fatalf("MkdirAll() error = %v", err)
				}
			} else if tt.yamlBody != "" {
				if err := os.MkdirAll(cfgDir, 0o755); err != nil {
					t.Fatalf("MkdirAll() error = %v", err)
				}
				if err := os.WriteFile(cfgPath, []byte(tt.yamlBody), 0o600); err != nil {
					t.Fatalf("WriteFile() error = %v", err)
				}
			}

			ctx := context.Background()
			if tt.cancelCtx {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}

			got, err := Load(ctx, tt.overrides)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Load() error = %v, want containing %q", err, tt.wantErr)
				}
				if tt.forbidText != "" && strings.Contains(err.Error(), tt.forbidText) {
					t.Fatalf("Load() error leaked secret: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if got != tt.want {
				t.Fatalf("Load() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
