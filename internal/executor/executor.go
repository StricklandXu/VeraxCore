// Package executor runs commands without knowing their business meaning.
package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

type Command struct {
	Name    string
	Args    []string
	Env     []string
	Timeout time.Duration
}

type Result struct {
	StartedAt  time.Time
	FinishedAt time.Time
	ExitCode   int
	Stdout     string
	Stderr     string
}

type ToolExecutor interface {
	Execute(context.Context, Command) (Result, error)
}

type OSExecutor struct{}

func (OSExecutor) Execute(ctx context.Context, command Command) (Result, error) {
	result := Result{StartedAt: time.Now().UTC(), ExitCode: -1}
	if command.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, command.Timeout)
		defer cancel()
	}
	// Arguments are passed directly to the executable, without a shell.
	cmd := exec.CommandContext(ctx, command.Name, command.Args...)
	cmd.Env = mergeEnv(os.Environ(), command.Env)
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	result.FinishedAt = time.Now().UTC()
	result.Stdout, result.Stderr = stdout.String(), stderr.String()
	if cmd.ProcessState != nil {
		result.ExitCode = cmd.ProcessState.ExitCode()
	}
	if ctx.Err() != nil && !errors.Is(err, ctx.Err()) {
		err = errors.Join(err, ctx.Err())
	}
	return result, err
}

func mergeEnv(base, overrides []string) []string {
	result := append([]string(nil), base...)
	for _, override := range overrides {
		key, _, ok := strings.Cut(override, "=")
		if !ok {
			continue
		}
		filtered := result[:0]
		for _, entry := range result {
			name, _, _ := strings.Cut(entry, "=")
			if !strings.EqualFold(name, key) {
				filtered = append(filtered, entry)
			}
		}
		result = append(filtered, override)
	}
	return result
}
