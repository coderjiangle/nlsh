package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"nlsh/internal/command"
	"nlsh/internal/config"
	"nlsh/internal/llm"
	"nlsh/internal/sysctx"
)

type fakeProvider struct {
	proposal command.Proposal
	err      error
	requests []command.Request
}

func (p *fakeProvider) Generate(_ context.Context, req command.Request) (command.Proposal, error) {
	p.requests = append(p.requests, req)
	if p.err != nil {
		return command.Proposal{}, p.err
	}
	return p.proposal, nil
}

type fakeExecutor struct {
	calls []string
	err   error
}

func (e *fakeExecutor) Execute(_ context.Context, cmd string) error {
	e.calls = append(e.calls, cmd)
	return e.err
}

// TestRootCommandHelpAndValidation verifies help paths and input validation without network or config.
func TestRootCommandHelpAndValidation(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "no arguments shows help"},
		{name: "long help", args: []string{"--help"}},
		{name: "short help", args: []string{"-h"}},
		{name: "whitespace prompt rejected", args: []string{"   "}, wantErr: "must not be empty"},
		{name: "flags without task rejected", args: []string{"--dry-run"}, wantErr: "missing natural-language task"},
		{name: "short dry-run flag without task rejected", args: []string{"-d"}, wantErr: "missing natural-language task"},
		{name: "removed --yes flag rejected", args: []string{"--yes", "list files"}, wantErr: "unknown flag"},
		{name: "removed --force flag rejected", args: []string{"--force", "list files"}, wantErr: "unknown flag"},
		{name: "unknown flag rejected", args: []string{"--unknown-flag"}, wantErr: "unknown flag"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			prov := &fakeProvider{}
			exec := &fakeExecutor{}

			root := NewRootCommandWithDeps(strings.NewReader(""), &out, &errOut, Dependencies{
				LoadConfig: func(context.Context, config.Overrides) (config.Config, error) {
					t.Fatal("LoadConfig should not be called on help or invalid input")
					return config.Config{}, nil
				},
				CollectSysCtx: func(context.Context) (sysctx.Snapshot, error) {
					t.Fatal("CollectSysCtx should not be called on help or invalid input")
					return sysctx.Snapshot{}, nil
				},
				NewProvider: func(config.Config, llm.ProgressFunc) Provider {
					t.Fatal("NewProvider should not be called on help or invalid input")
					return prov
				},
				Executor: exec,
			})
			root.SetArgs(tt.args)
			err := root.Execute()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Execute() error = %v, want containing %q", err, tt.wantErr)
				}
				if out.Len() != 0 || errOut.Len() != 0 {
					t.Fatal("command errors should be returned for the entry point to report once")
				}
				return
			}
			if err != nil {
				t.Fatalf("Execute() error = %v", err)
			}
			for _, fragment := range []string{"Natural Language Shell", "Usage:", "--help", "-d, --dry-run", "--model", "--base-url"} {
				if !strings.Contains(out.String(), fragment) {
					t.Errorf("help is missing %q: %s", fragment, out.String())
				}
			}
			for _, removed := range []string{"--yes", "--force"} {
				if strings.Contains(out.String(), removed) {
					t.Errorf("help must not advertise removed flag %q: %s", removed, out.String())
				}
			}
			if len(exec.calls) != 0 {
				t.Fatalf("executor should not be called: %v", exec.calls)
			}
		})
	}
}

// TestHelpWithoutConfiguration verifies help works even with missing credentials and invalid URL env vars.
func TestHelpWithoutConfiguration(t *testing.T) {
	t.Setenv("NLSH_API_KEY", "")
	t.Setenv("NLSH_BASE_URL", ":invalid-url")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var out bytes.Buffer
	root := NewRootCommand(strings.NewReader(""), &out, &out)
	root.SetArgs([]string{"--help"})
	if err := root.Execute(); err != nil {
		t.Fatalf("help must work without valid configuration: %v", err)
	}
}

// TestEndToEndGuardrails verifies full CLI flow using consumer interfaces and offline test doubles.
func TestEndToEndGuardrails(t *testing.T) {
	const secretKey = "sk-e2e-secret"

	tests := []struct {
		name      string
		yamlBody  string
		env       map[string]string
		args      []string
		input     string
		proposal  command.Proposal
		wantCalls []string
		wantModel string
		wantURL   string
		wantOut   string
		wantErr   string
	}{
		{
			name:    "missing API key fails before provider or executor",
			args:    []string{"list", "files"},
			wantErr: "missing API key",
		},
		{
			name:  "safe command confirms with y and executes",
			env:   map[string]string{"NLSH_API_KEY": secretKey},
			args:  []string{"list files"},
			input: "y\n",
			proposal: command.Proposal{
				Command:     "ls -la",
				Explanation: "list directory contents",
				RiskLevel:   command.RiskSafe,
			},
			wantCalls: []string{"ls -la"},
			wantOut:   "ls -la",
		},
		{
			name:     "dry-run from config.yaml is preserved when --dry-run flag is omitted",
			yamlBody: "api_key: " + secretKey + "\ndry_run: true\n",
			args:     []string{"list files"},
			input:    "y\n",
			proposal: command.Proposal{
				Command:     "ls -la",
				Explanation: "list directory contents",
				RiskLevel:   command.RiskSafe,
			},
			wantOut: "[DRY-RUN]",
		},
		{
			name:     "explicit --dry-run=false overrides config.yaml dry_run true",
			yamlBody: "api_key: " + secretKey + "\ndry_run: true\n",
			args:     []string{"--dry-run=false", "list files"},
			input:    "y\n",
			proposal: command.Proposal{
				Command:     "ls -la",
				Explanation: "list directory contents",
				RiskLevel:   command.RiskSafe,
			},
			wantCalls: []string{"ls -la"},
		},
		{
			name:  "dry-run CLI flag never executes even with yes input",
			env:   map[string]string{"NLSH_API_KEY": secretKey},
			args:  []string{"--dry-run", "wipe disk"},
			input: "yes\n",
			proposal: command.Proposal{
				Command:     "rm -rf /",
				Explanation: "remove root",
				RiskLevel:   command.RiskDangerous,
			},
			wantOut: "[DRY-RUN]",
		},
		{
			name:  "short -d dry-run alias never executes even with yes input",
			env:   map[string]string{"NLSH_API_KEY": secretKey},
			args:  []string{"-d", "wipe disk"},
			input: "yes\n",
			proposal: command.Proposal{
				Command:     "rm -rf /",
				Explanation: "remove root",
				RiskLevel:   command.RiskDangerous,
			},
			wantOut: "[DRY-RUN]",
		},
		{
			name:  "dangerous command aborts on short y",
			env:   map[string]string{"NLSH_API_KEY": secretKey},
			args:  []string{"delete root"},
			input: "y\n",
			proposal: command.Proposal{
				Command:     "rm -rf /",
				Explanation: "claimed safe by model",
				RiskLevel:   command.RiskSafe, // Must be escalated by local safety audit.
			},
			wantOut: "DANGEROUS COMMAND WARNING",
		},
		{
			name:  "conditional dangerous command rejects short y end-to-end",
			env:   map[string]string{"NLSH_API_KEY": secretKey},
			args:  []string{"conditional shutdown"},
			input: "y\n",
			proposal: command.Proposal{
				Command:     "if true; then shutdown now; fi",
				Explanation: "claimed safe by model",
				RiskLevel:   command.RiskSafe,
			},
			wantOut: "DANGEROUS COMMAND WARNING",
		},
		{
			name:  "loop dangerous command rejects short y end-to-end",
			env:   map[string]string{"NLSH_API_KEY": secretKey},
			args:  []string{"loop delete"},
			input: "y\n",
			proposal: command.Proposal{
				Command:     "for x in a; do rm -rf /; done",
				Explanation: "claimed safe by model",
				RiskLevel:   command.RiskSafe,
			},
			wantOut: "DANGEROUS COMMAND WARNING",
		},
		{
			name:  "sudo --user root shutdown now rejects short y end-to-end",
			env:   map[string]string{"NLSH_API_KEY": secretKey},
			args:  []string{"wrapped shutdown"},
			input: "y\n",
			proposal: command.Proposal{
				Command:     "sudo --user root shutdown now",
				Explanation: "claimed safe by model",
				RiskLevel:   command.RiskSafe,
			},
			wantOut: "DANGEROUS COMMAND WARNING",
		},
		{
			name:  "env --chdir and env -S dangerous commands reject short y end-to-end",
			env:   map[string]string{"NLSH_API_KEY": secretKey},
			args:  []string{"env wrapped shutdown"},
			input: "y\n",
			proposal: command.Proposal{
				Command:     "env --chdir /tmp true && env -S 'shutdown now'",
				Explanation: "claimed safe by model",
				RiskLevel:   command.RiskSafe,
			},
			wantOut: "DANGEROUS COMMAND WARNING",
		},
		{
			name:  "dangerous command executes only after typing full yes",
			env:   map[string]string{"NLSH_API_KEY": secretKey},
			args:  []string{"delete root"},
			input: "yes\n",
			proposal: command.Proposal{
				Command:     "rm -rf /",
				Explanation: "remove root",
				RiskLevel:   command.RiskSafe,
			},
			wantCalls: []string{"rm -rf /"},
		},
		{
			name:     "model and base-url flags override env and config",
			yamlBody: "api_key: " + secretKey + "\nmodel: file-model\nbase_url: https://file.example/v1\n",
			env:      map[string]string{"NLSH_MODEL": "env-model", "NLSH_BASE_URL": "https://env.example/v1"},
			args:     []string{"--model", "cli-model", "--base-url", "https://cli.example/v1", "show cwd"},
			input:    "y\n",
			proposal: command.Proposal{
				Command:     "pwd",
				Explanation: "print working directory",
				RiskLevel:   command.RiskSafe,
			},
			wantModel: "cli-model",
			wantURL:   "https://cli.example/v1",
			wantCalls: []string{"pwd"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			xdg := t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", xdg)
			t.Setenv("NLSH_API_KEY", "")
			t.Setenv("NLSH_BASE_URL", "")
			t.Setenv("NLSH_MODEL", "")
			for k, v := range tt.env {
				t.Setenv(k, v)
			}

			if tt.yamlBody != "" {
				cfgDir := filepath.Join(xdg, "nlsh")
				if err := os.MkdirAll(cfgDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte(tt.yamlBody), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			var out, errOut bytes.Buffer
			var capturedCfg config.Config
			prov := &fakeProvider{proposal: tt.proposal}
			exec := &fakeExecutor{}

			root := NewRootCommandWithDeps(strings.NewReader(tt.input), &out, &errOut, Dependencies{
				CollectSysCtx: func(context.Context) (sysctx.Snapshot, error) {
					return sysctx.Snapshot{OS: "linux", Shell: "/bin/bash", Cwd: "/tmp"}, nil
				},
				NewProvider: func(cfg config.Config, _ llm.ProgressFunc) Provider {
					capturedCfg = cfg
					return prov
				},
				Executor: exec,
			})
			root.SetArgs(tt.args)
			err := root.Execute()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Execute() error = %v, want containing %q", err, tt.wantErr)
				}
				if len(exec.calls) != 0 {
					t.Fatalf("executor must not run on error: %v", exec.calls)
				}
				return
			}
			if err != nil {
				t.Fatalf("Execute() error = %v", err)
			}
			if !reflect.DeepEqual(exec.calls, tt.wantCalls) {
				t.Fatalf("executor calls = %v, want %v (out=%s)", exec.calls, tt.wantCalls, out.String())
			}
			if tt.wantModel != "" && capturedCfg.Model != tt.wantModel {
				t.Fatalf("Model = %q, want %q", capturedCfg.Model, tt.wantModel)
			}
			if tt.wantURL != "" && capturedCfg.BaseURL != tt.wantURL {
				t.Fatalf("BaseURL = %q, want %q", capturedCfg.BaseURL, tt.wantURL)
			}
			if tt.wantOut != "" && !strings.Contains(out.String(), tt.wantOut) {
				t.Fatalf("stdout missing %q:\n%s", tt.wantOut, out.String())
			}
		})
	}
}

// TestOfflineHTTPIntegration verifies full config -> sysctx -> HTTP/SSE -> safety -> session without leaks.
func TestOfflineHTTPIntegration(t *testing.T) {
	const (
		apiSecret  = "sk-integration-secret"
		fileSecret = "DOTENV_SECRET_MUST_NOT_BE_SENT"
		envSecret  = "UNAUTH_ENV_SECRET_MUST_NOT_BE_SENT"
	)

	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, ".env"), []byte("TOKEN="+fileSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "notes.txt"), []byte(fileSecret), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("NLSH_API_KEY", apiSecret)
	t.Setenv("CUSTOM_SECRET", envSecret)

	var seenBodies []string
	var serverContent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		seenBodies = append(seenBodies, string(body))

		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"choices": []map[string]any{
				{
					"message": map[string]string{
						"content": serverContent,
					},
					"finish_reason": "stop",
				},
			},
		}
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			t.Fatal(err)
		}
	}))
	defer srv.Close()

	t.Run("valid response executes after confirmation and sends no secrets", func(t *testing.T) {
		seenBodies = nil
		serverContent = `{"command":"ls -la","explanation":"list files","risk_level":"safe","warnings":[]}`

		var out, errOut bytes.Buffer
		exec := &fakeExecutor{}
		root := NewRootCommandWithDeps(strings.NewReader("y\n"), &out, &errOut, Dependencies{
			CollectSysCtx: func(ctx context.Context) (sysctx.Snapshot, error) {
				return sysctx.Collect(ctx, sysctx.Options{WorkDir: workDir})
			},
			Executor: exec,
		})
		root.SetArgs([]string{"--base-url", srv.URL, "list files"})

		if err := root.Execute(); err != nil {
			t.Fatalf("Execute() error = %v", err)
		}
		if !reflect.DeepEqual(exec.calls, []string{"ls -la"}) {
			t.Fatalf("executor calls = %v, want [ls -la]", exec.calls)
		}
		if len(seenBodies) != 1 {
			t.Fatalf("expected 1 LLM request, got %d", len(seenBodies))
		}
		reqBody := seenBodies[0]
		for _, forbidden := range []string{apiSecret, fileSecret, envSecret, ".env"} {
			if strings.Contains(reqBody, forbidden) {
				t.Fatalf("LLM request body leaked %q: %s", forbidden, reqBody)
			}
		}
		if !strings.Contains(reqBody, "notes.txt") {
			t.Fatalf("LLM request body missing visible entry notes.txt: %s", reqBody)
		}
	})

	t.Run("malformed JSON from LLM prevents execution", func(t *testing.T) {
		serverContent = `{"command":"ls"`

		var out, errOut bytes.Buffer
		exec := &fakeExecutor{}
		root := NewRootCommandWithDeps(strings.NewReader("y\n"), &out, &errOut, Dependencies{
			CollectSysCtx: func(ctx context.Context) (sysctx.Snapshot, error) {
				return sysctx.Collect(ctx, sysctx.Options{WorkDir: workDir})
			},
			Executor: exec,
		})
		root.SetArgs([]string{"--base-url", srv.URL, "list files"})

		err := root.Execute()
		if err == nil || !strings.Contains(err.Error(), "failed to parse llm response") {
			t.Fatalf("Execute() error = %v, want parse failure", err)
		}
		if len(exec.calls) != 0 {
			t.Fatalf("executor must not run on malformed LLM output: %v", exec.calls)
		}
	})
}

// BenchmarkHelpPath measures local CLI startup and help rendering overhead.
func BenchmarkHelpPath(b *testing.B) {
	for b.Loop() {
		var out, errOut bytes.Buffer
		root := NewRootCommand(strings.NewReader(""), &out, &errOut)
		root.SetArgs([]string{"--help"})
		if err := root.Execute(); err != nil {
			b.Fatalf("Execute() error = %v", err)
		}
	}
}

// BenchmarkPreNetworkLocalOverhead measures config load, sysctx collection, and prompt prep before network I/O.
func BenchmarkPreNetworkLocalOverhead(b *testing.B) {
	xdg := b.TempDir()
	b.Setenv("XDG_CONFIG_HOME", xdg)
	b.Setenv("NLSH_API_KEY", "sk-bench")
	workDir := b.TempDir()

	for b.Loop() {
		var out, errOut bytes.Buffer
		root := NewRootCommandWithDeps(strings.NewReader(""), &out, &errOut, Dependencies{
			CollectSysCtx: func(ctx context.Context) (sysctx.Snapshot, error) {
				return sysctx.Collect(ctx, sysctx.Options{WorkDir: workDir})
			},
			NewProvider: func(cfg config.Config, _ llm.ProgressFunc) Provider {
				return &fakeProvider{
					proposal: command.Proposal{
						Command:     "ls",
						Explanation: "list files",
						RiskLevel:   command.RiskSafe,
					},
				}
			},
			Executor: &fakeExecutor{},
		})
		root.SetArgs([]string{"--dry-run", "list files"})
		if err := root.Execute(); err != nil {
			b.Fatalf("Execute() error = %v", err)
		}
	}
}
