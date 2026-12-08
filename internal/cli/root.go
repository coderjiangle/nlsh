// Package cli defines the command-line interface, dependency wiring, and end-to-end execution flow.
package cli

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"nlsh/internal/command"
	"nlsh/internal/config"
	"nlsh/internal/executor"
	"nlsh/internal/llm"
	"nlsh/internal/safety"
	"nlsh/internal/sysctx"
)

// Dependencies injects lazy runtime capabilities and allows offline test doubles.
type Dependencies struct {
	LoadConfig    func(ctx context.Context, overrides config.Overrides) (config.Config, error)
	CollectSysCtx func(ctx context.Context) (sysctx.Snapshot, error)
	NewProvider   func(cfg config.Config, progress llm.ProgressFunc) Provider
	Executor      Executor
	Clipboard     executor.ClipboardWriter
}

// executorRunnerAdapter bridges a minimal cli.Executor to executor.ShellRunner.
type executorRunnerAdapter struct {
	exec Executor
}

// Run forwards command execution to the wrapped cli.Executor.
func (a executorRunnerAdapter) Run(ctx context.Context, commandText string, _ io.Reader, _, _ io.Writer) error {
	return a.exec.Execute(ctx, commandText)
}

// NewRootCommand creates the root nlsh command using default production dependencies.
func NewRootCommand(in io.Reader, out, errOut io.Writer) *cobra.Command {
	return NewRootCommandWithDeps(in, out, errOut, Dependencies{})
}

// NewRootCommandWithDeps creates the root nlsh command with injected dependencies.
func NewRootCommandWithDeps(in io.Reader, out, errOut io.Writer, deps Dependencies) *cobra.Command {
	var (
		modelFlag   string
		baseURLFlag string
		dryRunFlag  bool
		yesFlag     bool
		forceFlag   bool
	)

	root := &cobra.Command{
		Use:   "nlsh [task description...]",
		Short: "Natural Language Shell",
		Long: "Natural Language Shell (nlsh) translates natural-language tasks into Linux shell commands,\n" +
			"audits them locally for safety, previews the result, and asks for confirmation before execution.",
		Args:          cobra.ArbitraryArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				if anyTaskFlagChanged(cmd) {
					return errors.New("missing natural-language task description")
				}
				return cmd.Help()
			}

			prompt := strings.TrimSpace(strings.Join(args, " "))
			if prompt == "" {
				return errors.New("task description must not be empty")
			}

			overrides := buildConfigOverrides(cmd, modelFlag, baseURLFlag, dryRunFlag)
			return runPipeline(cmd.Context(), prompt, overrides, yesFlag, forceFlag, in, out, errOut, deps)
		},
	}

	flags := root.Flags()
	flags.StringVar(&modelFlag, "model", "", "Override the LLM model name")
	flags.StringVar(&baseURLFlag, "base-url", "", "Override the OpenAI-compatible API base URL")
	flags.BoolVar(&dryRunFlag, "dry-run", false, "Generate, audit, and preview the command without executing")
	flags.BoolVar(&yesFlag, "yes", false, "Skip interactive confirmation for safe and moderate commands (ignored for dangerous)")
	flags.BoolVar(&forceFlag, "force", false, "Skip interactive confirmation for dangerous commands (does not bypass safe/moderate)")

	root.CompletionOptions.DisableDefaultCmd = true
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errOut)
	return root
}

// anyTaskFlagChanged reports whether any task-execution flag was explicitly provided on the CLI.
func anyTaskFlagChanged(cmd *cobra.Command) bool {
	flags := cmd.Flags()
	for _, name := range []string{"model", "base-url", "dry-run", "yes", "force"} {
		if flags.Changed(name) {
			return true
		}
	}
	return false
}

// buildConfigOverrides translates explicitly changed CLI flags into config.Overrides pointers.
func buildConfigOverrides(cmd *cobra.Command, modelVal, baseURLVal string, dryRunVal bool) config.Overrides {
	var overrides config.Overrides
	flags := cmd.Flags()
	if flags.Changed("model") {
		overrides.Model = &modelVal
	}
	if flags.Changed("base-url") {
		overrides.BaseURL = &baseURLVal
	}
	if flags.Changed("dry-run") {
		overrides.DryRun = &dryRunVal
	}
	return overrides
}

// runPipeline executes the end-to-end config, sysctx, LLM generation, safety audit, and confirmation flow.
func runPipeline(
	ctx context.Context,
	prompt string,
	overrides config.Overrides,
	yesFlag, forceFlag bool,
	in io.Reader,
	out, errOut io.Writer,
	deps Dependencies,
) error {
	loadCfg := deps.LoadConfig
	if loadCfg == nil {
		loadCfg = config.Load
	}
	cfg, err := loadCfg(ctx, overrides)
	if err != nil {
		return err
	}

	collectCtx := deps.CollectSysCtx
	if collectCtx == nil {
		collectCtx = func(c context.Context) (sysctx.Snapshot, error) {
			return sysctx.Collect(c, sysctx.Options{})
		}
	}
	snapshot, err := collectCtx(ctx)
	if err != nil {
		return err
	}

	// Show a spinner while waiting for the first token, then update its label once streaming starts.
	spin := newSpinner(errOut)
	var progressOnce sync.Once
	progressFn := func(_ string) {
		progressOnce.Do(func() {
			spin.SetLabel("Generating command...")
		})
	}

	newProvider := deps.NewProvider
	if newProvider == nil {
		newProvider = func(c config.Config, progress llm.ProgressFunc) Provider {
			return llm.NewClient(llm.Options{
				APIKey:     c.APIKey,
				BaseURL:    c.BaseURL,
				Model:      c.Model,
				Stream:     true,
				OnProgress: progress,
			})
		}
	}

	provider := newProvider(cfg, progressFn)
	spin.Start("Thinking...")
	proposal, err := provider.Generate(ctx, command.Request{
		Prompt: prompt,
		System: snapshot,
	})
	spin.Stop()
	if err != nil {
		return err
	}

	audited, _ := safety.AuditProposal(proposal)

	var runner executor.ShellRunner
	if deps.Executor != nil {
		if sr, ok := deps.Executor.(executor.ShellRunner); ok {
			runner = sr
		} else {
			runner = executorRunnerAdapter{exec: deps.Executor}
		}
	} else {
		runner = executor.NewOSRunner(in, out, errOut)
	}

	clipboard := deps.Clipboard
	if clipboard == nil {
		clipboard = executor.NewOSClipboard()
	}

	_, err = executor.RunSession(ctx, audited, executor.SessionOptions{
		Yes:       yesFlag,
		Force:     forceFlag,
		DryRun:    cfg.DryRun,
		In:        in,
		Out:       out,
		ErrOut:    errOut,
		Runner:    runner,
		Clipboard: clipboard,
	})
	return err
}
