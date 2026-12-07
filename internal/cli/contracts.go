package cli

import (
	"context"

	"nlsh/internal/command"
)

// Provider generates a proposal without executing the resulting shell command.
type Provider interface {
	Generate(ctx context.Context, request command.Request) (command.Proposal, error)
}

// Executor runs a command only after the caller completes auditing and confirmation.
type Executor interface {
	Execute(ctx context.Context, command string) error
}
