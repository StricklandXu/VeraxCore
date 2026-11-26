// Package scanner adapts tool-specific commands and output to structured facts.
package scanner

import (
	"context"
	"errors"

	"veraxcore/internal/executor"
	"veraxcore/internal/model"
)

func execution(tool string, result executor.Result, err error) model.ToolRun {
	run := model.ToolRun{
		Tool: tool, Status: model.ExecutionSuccess, ExitCode: result.ExitCode,
		StartedAt: result.StartedAt, FinishedAt: result.FinishedAt,
		Stdout: result.Stdout, Stderr: result.Stderr,
	}
	if err != nil {
		run.Status = model.ExecutionFailed
		run.Error = err.Error()
		if errors.Is(err, context.DeadlineExceeded) {
			run.Status = model.ExecutionTimeout
		} else if errors.Is(err, context.Canceled) {
			run.Status = model.ExecutionCanceled
		}
	}
	return run
}

func invalidOutput(run *model.ToolRun, err error) {
	run.Status = model.ExecutionFailed
	run.Error = err.Error()
}
