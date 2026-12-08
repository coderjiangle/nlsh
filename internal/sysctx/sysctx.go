// Package sysctx collects strictly read-only, privacy-safe host metadata for command generation.
package sysctx

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultMaxEntries limits the number of visible directory entry names included in a snapshot.
	DefaultMaxEntries = 50
	// DefaultMaxContextBytes caps the total byte budget of collected metadata fields and entries.
	DefaultMaxContextBytes = 4096

	readDirBatchSize   = 256
	minScanCap         = 1024
	osReleaseReadLimit = 8192
	kernelReadLimit    = 512
)

// Snapshot holds strictly read-only host metadata allowed to be sent to an LLM provider.
type Snapshot struct {
	OS               string   `json:"os"`
	Distro           string   `json:"distro,omitempty"`
	Kernel           string   `json:"kernel,omitempty"`
	Shell            string   `json:"shell,omitempty"`
	Cwd              string   `json:"cwd"`
	Entries          []string `json:"entries,omitempty"`
	EntriesTruncated bool     `json:"entries_truncated,omitempty"`
}

// Options configures bounds and target directory for read-only metadata collection.
type Options struct {
	WorkDir         string
	MaxEntries      int
	MaxContextBytes int
}

// probeConfig isolates host-specific paths and OS name for deterministic unit testing.
type probeConfig struct {
	osName        string
	osReleasePath string
	kernelPath    string
}

// Collect gathers allowed system metadata from the host without reading user files or secrets.
func Collect(ctx context.Context, opts Options) (Snapshot, error) {
	return collectWithConfig(ctx, opts, probeConfig{
		osName:        runtime.GOOS,
		osReleasePath: "/etc/os-release",
		kernelPath:    "/proc/sys/kernel/osrelease",
	})
}

// collectWithConfig performs read-only probing using the supplied probeConfig.
func collectWithConfig(ctx context.Context, opts Options, probe probeConfig) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, fmt.Errorf("collect system context: %w", err)
	}

	maxEntries := opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	maxBytes := opts.MaxContextBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxContextBytes
	}

	workDir := strings.TrimSpace(opts.WorkDir)
	if workDir == "" {
		var err error
		workDir, err = os.Getwd()
		if err != nil {
			return Snapshot{}, fmt.Errorf("resolve working directory: %w", err)
		}
	}

	// Only $SHELL is read; all other environment variables are excluded by design.
	shell := strings.TrimSpace(os.Getenv("SHELL"))

	// Distro and kernel metadata are optional and degrade to empty strings when unavailable.
	distro := readDistro(probe.osReleasePath)
	kernel := readKernel(probe.kernelPath)

	remaining := maxBytes
	osVal := takeWithinBudget(probe.osName, &remaining)
	distroVal := takeWithinBudget(distro, &remaining)
	kernelVal := takeWithinBudget(kernel, &remaining)
	shellVal := takeWithinBudget(shell, &remaining)
	cwdVal := takeWithinBudget(workDir, &remaining)

	entries, truncated, err := readVisibleEntries(ctx, workDir, maxEntries, remaining)
	if err != nil {
		return Snapshot{}, err
	}

	return Snapshot{
		OS:               osVal,
		Distro:           distroVal,
		Kernel:           kernelVal,
		Shell:            shellVal,
		Cwd:              cwdVal,
		Entries:          entries,
		EntriesTruncated: truncated,
	}, nil
}

// readVisibleEntries lists non-hidden entry names in workDir only, without recursing or reading files.
func readVisibleEntries(ctx context.Context, workDir string, maxEntries, budgetBytes int) ([]string, bool, error) {
	f, err := os.Open(workDir)
	if err != nil {
		return nil, false, fmt.Errorf("read working directory %q: %w", workDir, err)
	}

	scanCap := max(maxEntries*20, minScanCap)
	var visible []string
	scanned := 0
	scanLimited := false

	for {
		if err := ctx.Err(); err != nil {
			_ = f.Close() // Context already failed; preserve cancellation error.
			return nil, false, fmt.Errorf("read working directory %q: %w", workDir, err)
		}

		batch, readErr := f.ReadDir(readDirBatchSize)
		for _, entry := range batch {
			// Enforce scanCap before skipping dotfiles so directories full of hidden entries stay bounded.
			if scanned >= scanCap {
				scanLimited = true
				break
			}
			scanned++
			name := entry.Name()
			// Skip hidden entries (dotfiles such as .env, .git, .ssh) to minimize surface exposure.
			if strings.HasPrefix(name, ".") {
				continue
			}
			visible = append(visible, name)
		}

		if scanLimited || errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			_ = f.Close() // Preserve primary directory read error.
			return nil, false, fmt.Errorf("read working directory %q: %w", workDir, readErr)
		}
	}

	if err := f.Close(); err != nil {
		return nil, false, fmt.Errorf("close working directory %q: %w", workDir, err)
	}

	sort.Strings(visible)

	truncated := scanLimited
	var bounded []string
	remaining := budgetBytes

	for _, name := range visible {
		if len(bounded) >= maxEntries {
			truncated = true
			break
		}
		// Account for one separator byte per entry when budgeting context size.
		cost := len(name) + 1
		if cost > remaining {
			truncated = true
			break
		}
		bounded = append(bounded, name)
		remaining -= cost
	}

	return bounded, truncated, nil
}

// readDistro extracts a concise OS distribution label from os-release or degrades to empty.
func readDistro(path string) string {
	data, err := readBoundedFile(path, osReleaseReadLimit)
	if err != nil {
		return ""
	}

	var prettyName, name, versionID string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		val = unquoteOSRelease(strings.TrimSpace(val))
		switch key {
		case "PRETTY_NAME":
			prettyName = val
		case "NAME":
			name = val
		case "VERSION_ID":
			versionID = val
		}
	}
	if scanner.Err() != nil {
		return ""
	}

	if prettyName != "" {
		return prettyName
	}
	if name != "" && versionID != "" {
		return name + " " + versionID
	}
	return name
}

// readKernel reads the kernel release string or degrades to empty when unavailable.
func readKernel(path string) string {
	data, err := readBoundedFile(path, kernelReadLimit)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// readBoundedFile reads at most limit bytes from a system metadata file.
func readBoundedFile(path string, limit int64) ([]byte, error) {
	if path == "" {
		return nil, errors.New("empty metadata path")
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	data, readErr := io.ReadAll(io.LimitReader(f, limit))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return data, nil
}

// unquoteOSRelease strips matching single or double quotes from os-release values.
func unquoteOSRelease(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

// takeWithinBudget truncates s to fit within *remaining bytes on valid UTF-8 boundaries.
func takeWithinBudget(s string, remaining *int) string {
	if *remaining <= 0 || s == "" {
		return ""
	}
	if len(s) <= *remaining {
		*remaining -= len(s)
		return s
	}

	cut := *remaining
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	*remaining -= cut
	return s[:cut]
}
