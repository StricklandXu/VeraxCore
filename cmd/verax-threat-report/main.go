// Command verax-threat-report applies the demo threat model to a local replay archive.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"veraxcore/internal/threatreport"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("verax-threat-report", flag.ContinueOnError)
	flags.SetOutput(stderr)
	modelPath := flags.String("model", "", "local threat model JSON file")
	scenarioID := flags.String("scenario", "", "scenario ID in the threat model")
	input := flags.String("input", "", "local replay archive JSON file")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	if *modelPath == "" || *scenarioID == "" || *input == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "error: provide -model <file> -scenario <id> -input <archive>")
		return 1
	}
	report, err := threatreport.Generate(*modelPath, *scenarioID, *input)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}
