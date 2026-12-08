package sysctx

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestCollectWithConfig verifies metadata collection, privacy filtering, caps, degradation, and errors.
func TestCollectWithConfig(t *testing.T) {
	const (
		fileSecret = "FILE_SECRET_SHOULD_NOT_APPEAR"
		envSecret  = "ENV_SECRET_SHOULD_NOT_APPEAR"
		apiSecret  = "sk-api-secret-should-not-appear"
	)

	tests := []struct {
		name      string
		setup     func(t *testing.T) (opts Options, probe probeConfig)
		cancelCtx bool
		want      func(workDir string) Snapshot
		wantErr   string
		forbid    []string
	}{
		{
			name: "collects allowed metadata and excludes dotfiles, subdirs, file contents, and secrets",
			setup: func(t *testing.T) (Options, probeConfig) {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte(fileSecret), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("SECRET="+fileSecret), 0o600); err != nil {
					t.Fatal(err)
				}
				subDir := filepath.Join(dir, "subdir")
				if err := os.Mkdir(subDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(subDir, "nested.txt"), []byte(fileSecret), 0o600); err != nil {
					t.Fatal(err)
				}

				metaDir := t.TempDir()
				osRel := filepath.Join(metaDir, "os-release")
				if err := os.WriteFile(osRel, []byte("NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				kern := filepath.Join(metaDir, "osrelease")
				if err := os.WriteFile(kern, []byte("6.8.0-generic\n"), 0o600); err != nil {
					t.Fatal(err)
				}

				t.Setenv("SHELL", "/bin/zsh")
				t.Setenv("NLSH_API_KEY", apiSecret)
				t.Setenv("CUSTOM_SECRET", envSecret)

				return Options{WorkDir: dir}, probeConfig{
					osName:        "linux",
					osReleasePath: osRel,
					kernelPath:    kern,
				}
			},
			want: func(workDir string) Snapshot {
				return Snapshot{
					OS:      "linux",
					Distro:  "Ubuntu 24.04 LTS",
					Kernel:  "6.8.0-generic",
					Shell:   "/bin/zsh",
					Cwd:     workDir,
					Entries: []string{"README.md", "subdir"},
				}
			},
			forbid: []string{fileSecret, envSecret, apiSecret, ".env", "nested.txt"},
		},
		{
			name: "degrades gracefully when os-release and kernel files are missing",
			setup: func(t *testing.T) (Options, probeConfig) {
				dir := t.TempDir()
				t.Setenv("SHELL", "/bin/bash")
				return Options{WorkDir: dir}, probeConfig{
					osName:        "linux",
					osReleasePath: filepath.Join(dir, "missing-os-release"),
					kernelPath:    filepath.Join(dir, "missing-kernel"),
				}
			},
			want: func(workDir string) Snapshot {
				return Snapshot{
					OS:    "linux",
					Shell: "/bin/bash",
					Cwd:   workDir,
				}
			},
		},
		{
			name: "falls back to NAME and VERSION_ID when PRETTY_NAME is absent",
			setup: func(t *testing.T) (Options, probeConfig) {
				dir := t.TempDir()
				osRel := filepath.Join(t.TempDir(), "os-release")
				if err := os.WriteFile(osRel, []byte("NAME='Debian GNU/Linux'\nVERSION_ID=\"12\"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("SHELL", "")
				return Options{WorkDir: dir}, probeConfig{
					osName:        "linux",
					osReleasePath: osRel,
				}
			},
			want: func(workDir string) Snapshot {
				return Snapshot{
					OS:     "linux",
					Distro: "Debian GNU/Linux 12",
					Cwd:    workDir,
				}
			},
		},
		{
			name: "enforces MaxEntries limit and marks truncation",
			setup: func(t *testing.T) (Options, probeConfig) {
				dir := t.TempDir()
				for i := 0; i < 5; i++ {
					name := fmt.Sprintf("file-%d.txt", i)
					if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				t.Setenv("SHELL", "")
				return Options{WorkDir: dir, MaxEntries: 3}, probeConfig{osName: "linux"}
			},
			want: func(workDir string) Snapshot {
				return Snapshot{
					OS:               "linux",
					Cwd:              workDir,
					Entries:          []string{"file-0.txt", "file-1.txt", "file-2.txt"},
					EntriesTruncated: true,
				}
			},
		},
		{
			name: "enforces MaxContextBytes budget across entries",
			setup: func(t *testing.T) (Options, probeConfig) {
				dir := t.TempDir()
				for _, name := range []string{"a.txt", "b.txt", "very-long-filename-that-exceeds-budget.txt"} {
					if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				t.Setenv("SHELL", "")
				budget := len("linux") + len(dir) + len("a.txt") + 1 + len("b.txt") + 1
				return Options{WorkDir: dir, MaxEntries: 10, MaxContextBytes: budget}, probeConfig{osName: "linux"}
			},
			want: func(workDir string) Snapshot {
				return Snapshot{
					OS:               "linux",
					Cwd:              workDir,
					Entries:          []string{"a.txt", "b.txt"},
					EntriesTruncated: true,
				}
			},
		},
		{
			name: "cancelled context aborts collection",
			setup: func(t *testing.T) (Options, probeConfig) {
				return Options{WorkDir: t.TempDir()}, probeConfig{osName: "linux"}
			},
			cancelCtx: true,
			wantErr:   context.Canceled.Error(),
		},
		{
			name: "missing working directory returns error",
			setup: func(t *testing.T) (Options, probeConfig) {
				missing := filepath.Join(t.TempDir(), "does-not-exist")
				return Options{WorkDir: missing}, probeConfig{osName: "linux"}
			},
			wantErr: "read working directory",
		},
		{
			name: "file path passed as working directory returns error",
			setup: func(t *testing.T) (Options, probeConfig) {
				filePath := filepath.Join(t.TempDir(), "regular-file")
				if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				return Options{WorkDir: filePath}, probeConfig{osName: "linux"}
			},
			wantErr: "read working directory",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts, probe := tt.setup(t)
			ctx := context.Background()
			if tt.cancelCtx {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}

			got, err := collectWithConfig(ctx, opts, probe)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("collectWithConfig() error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("collectWithConfig() error = %v", err)
			}

			want := tt.want(opts.WorkDir)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("collectWithConfig() = %+v, want %+v", got, want)
			}

			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("json.Marshal() error = %v", err)
			}
			for _, forbidden := range tt.forbid {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("snapshot leaked forbidden data %q: %s", forbidden, string(raw))
				}
			}
		})
	}
}

// TestCollectDefaults verifies Collect works with zero Options and real current directory.
func TestCollectDefaults(t *testing.T) {
	got, err := Collect(context.Background(), Options{})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if got.OS == "" {
		t.Fatal("Collect() OS should not be empty")
	}
	if got.Cwd == "" {
		t.Fatal("Collect() Cwd should not be empty")
	}
}

// TestReadVisibleEntriesBoundsDotfileScans verifies scanCap stops scanning directories dominated by hidden files.
func TestReadVisibleEntriesBoundsDotfileScans(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < minScanCap+5; i++ {
		name := fmt.Sprintf(".hidden-%04d", i)
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	got, err := collectWithConfig(context.Background(), Options{WorkDir: dir, MaxEntries: 5}, probeConfig{osName: "linux"})
	if err != nil {
		t.Fatalf("collectWithConfig() error = %v", err)
	}
	if len(got.Entries) != 0 {
		t.Fatalf("Entries = %v, want empty for dotfiles-only directory", got.Entries)
	}
	if !got.EntriesTruncated {
		t.Fatal("EntriesTruncated = false, want true when hidden files exceed scanCap")
	}
}
