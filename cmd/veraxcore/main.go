package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"veraxcore/internal/app"
	"veraxcore/internal/executor"
	"veraxcore/internal/model"
	"veraxcore/internal/repository"
	"veraxcore/internal/rules"
	"veraxcore/internal/scanner"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("veraxcore", flag.ContinueOnError)
	flags.SetOutput(stderr)
	targetURL := flags.String("target", "", "single HTTP(S) target URL")
	assetType := flags.String("asset-type", "web", "asset type from rules configuration")
	rulesPath := flags.String("rules", "configs/rules.json", "rules JSON path")
	dbPath := flags.String("db", "data/veraxcore.db", "SQLite database path")
	nmapBinary := flags.String("nmap", "nmap", "Nmap executable path")
	nucleiBinary := flags.String("nuclei", "nuclei", "Nuclei executable path")
	timeout := flags.Duration("tool-timeout", 45*time.Second, "maximum duration per tool")
	runtimeDir := flags.String("runtime-dir", ".runtime/nuclei", "isolated Nuclei configuration/cache directory")
	jsonOutput := flags.Bool("json", false, "print the structured report as JSON")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	if flags.NArg() != 0 || *timeout <= 0 {
		fmt.Fprintln(stderr, "error: no positional arguments allowed; tool-timeout must be positive")
		return 1
	}
	target, err := app.ParseTarget(*targetURL, *assetType)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	config, err := rules.Load(*rulesPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	profile, err := rules.Select(config, target.AssetType)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	env, err := scanner.PrepareNucleiEnvironment(*runtimeDir)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	repo, err := repository.OpenSQLite(ctx, *dbPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	defer repo.Close()
	runner := app.Runner{
		Ports:           scanner.Nmap{Executor: executor.OSExecutor{}, Binary: *nmapBinary, Timeout: *timeout},
		Vulnerabilities: scanner.Nuclei{Executor: executor.OSExecutor{}, Binary: *nucleiBinary, Timeout: *timeout, Env: env},
		Repository:      repo,
	}
	report, err := runner.Run(ctx, target, profile)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if *jsonOutput {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(report); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	} else {
		printSummary(stdout, report, *dbPath)
	}
	for _, result := range report.Checks {
		if result.Verdict == model.Unknown {
			return 3
		}
	}
	for _, result := range report.Checks {
		if result.Verdict == model.NonCompliant {
			return 2
		}
	}
	if report.Status == "partial" {
		return 3
	}
	return 0
}

func printSummary(writer io.Writer, report model.Report, dbPath string) {
	fmt.Fprintf(writer, "任务: %s\n目标: %s\n资产类型: %s\n执行: %s\n", report.ID, report.Target.URL, report.Target.AssetType, report.Status)
	for _, run := range []model.ToolRun{report.Nmap.Execution, report.Nuclei.Execution} {
		fmt.Fprintf(writer, "%s: %s (exit=%d)\n", run.Tool, run.Status, run.ExitCode)
		if run.Error != "" {
			fmt.Fprintf(writer, "  错误: %s\n", run.Error)
		}
	}
	for _, result := range report.Checks {
		label := "无法判定"
		switch result.Verdict {
		case model.Compliant:
			label = "符合预期"
		case model.NonCompliant:
			label = "不符合预期"
		}
		fmt.Fprintf(writer, "[%s] %s — %s\n", label, result.Name, result.Reason)
	}
	fmt.Fprintf(writer, "已保存至: %s\n", dbPath)
}
