// Command verax-threat-run manages VeraxCore demo observations and offline reviews.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"veraxcore/internal/threatreview"
	"veraxcore/internal/threatrun"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("verax-threat-run", flag.ContinueOnError)
	flags.SetOutput(stderr)
	mode := flags.String("mode", "plan", "plan, execute, list, report, replay, submit, status, cancel or run-next")
	modelPath := flags.String("model", "configs/p5-demo-threat-model.json", "P5 demo threat model")
	rulesPath := flags.String("rules", "configs/p5-rules.json", "P5 demo rule catalog")
	scenario := flags.String("scenario", "", "scenario ID for plan or execute")
	database := flags.String("db", ".runtime/acceptance/p5/p5.sqlite", "dedicated P5 SQLite database")
	reviewDatabase := flags.String("review-db", ".runtime/acceptance/p6/p6.sqlite", "dedicated P6 review SQLite database")
	archives := flags.String("archives", ".runtime/acceptance/p5/evidence", "batch evidence directory")
	task := flags.String("task", "", "P5 task ID for report, replay or submit; review task ID for status or cancel")
	limit := flags.Int("limit", 20, "number of recent tasks to list (1–100)")
	fault := flags.String("fault", "", "demo regression only: fail http_wire after capturing the response")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	if flags.NArg() != 0 {
		return fail(stderr, fmt.Errorf("unexpected positional arguments"))
	}
	reviewMode := *mode == "submit" || *mode == "status" || *mode == "cancel" || *mode == "run-next"
	var flagErr error
	flags.Visit(func(option *flag.Flag) {
		switch {
		case reviewMode:
			switch option.Name {
			case "mode", "review-db":
				return
			case "task":
				if *mode != "run-next" {
					return
				}
			case "db":
				if *mode == "submit" {
					return
				}
			}
			flagErr = fmt.Errorf("%s does not take -%s", *mode, option.Name)
		case option.Name == "review-db":
			flagErr = fmt.Errorf("-review-db requires submit, status, cancel or run-next mode")
		case *mode == "list" && option.Name != "mode" && option.Name != "db" && option.Name != "limit":
			flagErr = fmt.Errorf("list does not take -%s", option.Name)
		case *mode != "list" && option.Name == "limit":
			flagErr = fmt.Errorf("-limit requires list mode")
		}
	})
	if flagErr != nil {
		return fail(stderr, flagErr)
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if reviewMode {
		return runReview(ctx, *mode, *database, *reviewDatabase, *task, encoder, stderr)
	}
	switch *mode {
	case "list", "report", "replay":
		if *mode != "list" && (*task == "" || *scenario != "" || *fault != "") {
			return fail(stderr, fmt.Errorf("%s requires -task and does not take -scenario or -fault", *mode))
		}
		store, err := threatrun.OpenReadOnlyStore(ctx, *database)
		if err != nil {
			return fail(stderr, err)
		}
		defer store.Close()
		if *mode == "list" {
			runs, err := store.ListRecent(ctx, *limit)
			if err != nil {
				return fail(stderr, err)
			}
			return writeOutput(encoder, stderr, runs)
		}
		report, err := store.Get(ctx, *task)
		if err != nil {
			return fail(stderr, err)
		}
		if *mode == "replay" {
			result, err := threatrun.Recompute(report)
			if err != nil {
				return fail(stderr, err)
			}
			return writeOutput(encoder, stderr, result)
		}
		return writeOutput(encoder, stderr, report)
	case "plan", "execute":
		if *scenario == "" || *task != "" || (*mode == "plan" && *fault != "") {
			return fail(stderr, fmt.Errorf("plan and execute require -scenario; -task is for report and -fault is for execute"))
		}
		plan, err := threatrun.BuildPlan(*modelPath, *rulesPath, *scenario)
		if err != nil {
			return fail(stderr, err)
		}
		if *mode == "plan" {
			return writeOutput(encoder, stderr, plan)
		}
		if err := threatrun.ValidateFault(plan, *fault); err != nil {
			return fail(stderr, err)
		}
		store, err := threatrun.OpenStore(ctx, *database)
		if err != nil {
			return fail(stderr, err)
		}
		defer store.Close()
		report, err := threatrun.Execute(ctx, store, *archives, plan, *fault)
		if err != nil {
			return fail(stderr, err)
		}
		if code := writeOutput(encoder, stderr, report); code != 0 {
			return code
		}
		if report.Status != threatrun.RunCompleted {
			return fail(stderr, fmt.Errorf("task %s finished with status %s", report.ID, report.Status))
		}
		return 0
	default:
		return fail(stderr, fmt.Errorf("unknown mode %q; use plan, execute, list, report, replay, submit, status, cancel or run-next", *mode))
	}
}

func runReview(ctx context.Context, mode, database, reviewDatabase, taskID string, encoder *json.Encoder, stderr io.Writer) int {
	if mode != "run-next" && strings.TrimSpace(taskID) == "" {
		return fail(stderr, fmt.Errorf("%s requires -task", mode))
	}
	store, err := threatreview.OpenStore(ctx, reviewDatabase)
	if err != nil {
		return fail(stderr, err)
	}
	defer store.Close()

	if mode == "run-next" {
		task, err := store.RunNext(ctx)
		if err != nil {
			return fail(stderr, err)
		}
		if code := writeOutput(encoder, stderr, task); code != 0 {
			return code
		}
		if task != nil && task.Status == threatreview.Failed {
			return fail(stderr, fmt.Errorf("review task %s failed: %s", task.ID, task.Error))
		}
		return 0
	}

	var task threatreview.Task
	switch mode {
	case "submit":
		task, err = store.Submit(ctx, database, taskID)
	case "status":
		task, err = store.Status(ctx, taskID)
	case "cancel":
		task, err = store.Cancel(ctx, taskID)
	}
	if err != nil {
		return fail(stderr, err)
	}
	return writeOutput(encoder, stderr, task)
}

func writeOutput(encoder *json.Encoder, stderr io.Writer, value any) int {
	if err := encoder.Encode(value); err != nil {
		return fail(stderr, err)
	}
	return 0
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "error:", err)
	return 1
}
