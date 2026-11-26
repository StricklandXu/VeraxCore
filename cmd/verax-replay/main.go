// Command verax-replay evaluates archived demo observations without running tools.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"veraxcore/internal/replay"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("verax-replay", flag.ContinueOnError)
	flags.SetOutput(stderr)
	input := flags.String("input", "", "local replay JSON file")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	if *input == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "error: provide -input <local JSON file>")
		return 1
	}
	file, err := os.Open(*input)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	defer file.Close()

	synthetic, records, err := replay.ReadInput(file)
	if err != nil {
		fmt.Fprintln(stderr, "error: invalid replay JSON:", err)
		return 1
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(replay.Evaluate(synthetic, records)); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}
