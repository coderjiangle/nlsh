// Command nlsh provides the Natural Language Shell CLI.
package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"

	"nlsh/internal/cli"
	"nlsh/internal/executor"
)

// main wires terminal streams, signal cancellation, and exit-status mapping.
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	root := cli.NewRootCommand(os.Stdin, os.Stdout, os.Stderr)
	if err := root.ExecuteContext(ctx); err != nil {
		stop()
		var exitErr *executor.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.Code)
		}
		log.New(os.Stderr, "nlsh: ", 0).Print(err)
		os.Exit(1)
	}
	stop()
}
