// Package config loads and validates runtime configuration from YAML, environment variables, and CLI overrides.
package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// DefaultBaseURL is used when no base URL is configured in file, env, or CLI flags.
	DefaultBaseURL = "https://api.openai.com/v1"
	// DefaultModel is used when no model is configured in file, env, or CLI flags.
	DefaultModel = "gpt-4o-mini"

	envAPIKey        = "NLSH_API_KEY"
	envBaseURL       = "NLSH_BASE_URL"
	envModel         = "NLSH_MODEL"
	envXDGConfigHome = "XDG_CONFIG_HOME"
)

// Config holds the resolved runtime settings for LLM requests and preview behavior.
type Config struct {
	APIKey  string
	BaseURL string
	Model   string
	DryRun  bool
}

// Overrides carries explicit CLI flag values; nil fields leave lower-priority settings intact.
type Overrides struct {
	Model   *string
	BaseURL *string
	DryRun  *bool
}

// fileConfig mirrors config.yaml with pointer fields to distinguish omitted keys from explicit values.
type fileConfig struct {
	APIKey  *string `yaml:"api_key"`
	BaseURL *string `yaml:"base_url"`
	Model   *string `yaml:"model"`
	DryRun  *bool   `yaml:"dry_run"`
}

// ResolvePath returns the configuration file path using XDG_CONFIG_HOME or ~/.config.
func ResolvePath() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv(envXDGConfigHome)); xdg != "" {
		return filepath.Join(xdg, "nlsh", "config.yaml"), nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory for config path: %w", err)
	}
	return filepath.Join(home, ".config", "nlsh", "config.yaml"), nil
}

// Load reads config.yaml if present, applies environment and CLI overrides, fills defaults, and validates.
func Load(ctx context.Context, overrides Overrides) (Config, error) {
	if err := ctx.Err(); err != nil {
		return Config{}, fmt.Errorf("load config: %w", err)
	}

	path, err := ResolvePath()
	if err != nil {
		return Config{}, err
	}

	return loadFromPath(ctx, path, overrides)
}

// loadFromPath performs the layered configuration merge against a specific file path.
func loadFromPath(ctx context.Context, path string, overrides Overrides) (Config, error) {
	if err := ctx.Err(); err != nil {
		return Config{}, fmt.Errorf("load config: %w", err)
	}

	fileCfg, err := readFileConfig(path)
	if err != nil {
		return Config{}, err
	}

	var cfg Config
	var baseURLSet, modelSet bool

	// Layer 1 (lowest): config.yaml values.
	if fileCfg.APIKey != nil {
		cfg.APIKey = strings.TrimSpace(*fileCfg.APIKey)
	}
	if fileCfg.BaseURL != nil {
		cfg.BaseURL = strings.TrimSpace(*fileCfg.BaseURL)
		baseURLSet = true
	}
	if fileCfg.Model != nil {
		cfg.Model = strings.TrimSpace(*fileCfg.Model)
		modelSet = true
	}
	if fileCfg.DryRun != nil {
		cfg.DryRun = *fileCfg.DryRun
	}

	// Layer 2 (middle): non-empty NLSH_* environment variables.
	if v := strings.TrimSpace(os.Getenv(envAPIKey)); v != "" {
		cfg.APIKey = v
	}
	if v := strings.TrimSpace(os.Getenv(envBaseURL)); v != "" {
		cfg.BaseURL = v
		baseURLSet = true
	}
	if v := strings.TrimSpace(os.Getenv(envModel)); v != "" {
		cfg.Model = v
		modelSet = true
	}

	// Layer 3 (highest): explicit CLI overrides, preserving explicit empty strings or false.
	if overrides.BaseURL != nil {
		cfg.BaseURL = strings.TrimSpace(*overrides.BaseURL)
		baseURLSet = true
	}
	if overrides.Model != nil {
		cfg.Model = strings.TrimSpace(*overrides.Model)
		modelSet = true
	}
	if overrides.DryRun != nil {
		cfg.DryRun = *overrides.DryRun
	}

	// Fill defaults only for fields not set by any layer.
	if !baseURLSet {
		cfg.BaseURL = DefaultBaseURL
	}
	if !modelSet {
		cfg.Model = DefaultModel
	}

	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// readFileConfig decodes YAML strictly while allowing a missing or empty config file.
func readFileConfig(path string) (fileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileConfig{}, nil
		}
		return fileConfig{}, fmt.Errorf("read config file %q: %w", path, err)
	}

	if len(bytes.TrimSpace(data)) == 0 {
		return fileConfig{}, nil
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var cfg fileConfig
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return fileConfig{}, nil
		}
		return fileConfig{}, fmt.Errorf("parse config file %q: %w", path, err)
	}

	// Reject multi-document YAML payloads to avoid silently ignoring trailing entries.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fileConfig{}, fmt.Errorf("parse config file %q: unexpected extra YAML document", path)
	}

	return cfg, nil
}

// Validate checks required settings and ensures error messages never reveal the API key.
func (c Config) Validate() error {
	if strings.TrimSpace(c.APIKey) == "" {
		return errors.New("missing API key: set NLSH_API_KEY or api_key in config.yaml")
	}
	if strings.TrimSpace(c.BaseURL) == "" {
		return errors.New("invalid base URL: value must not be empty")
	}

	parsed, err := url.Parse(c.BaseURL)
	if err != nil {
		return errors.New("invalid base URL: must be a valid http or https URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("invalid base URL scheme %q: must be http or https", parsed.Scheme)
	}
	if parsed.Host == "" {
		return errors.New("invalid base URL: host must not be empty")
	}
	if strings.TrimSpace(c.Model) == "" {
		return errors.New("invalid model: value must not be empty")
	}

	return nil
}
