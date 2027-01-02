// Command mcplint lints MCP configuration files for security misconfigurations.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/config"
	"github.com/antoninalewicka/mcplint/internal/discover"
	"github.com/antoninalewicka/mcplint/internal/format"
	"github.com/antoninalewicka/mcplint/internal/parser"
	"github.com/antoninalewicka/mcplint/internal/rules"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcplint", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		formatFlag    = fs.String("format", "text", "output format: text, json, sarif")
		configFlag    = fs.String("config", "", "path to .mcplint.yaml configuration file")
		failOnFlag    = fs.String("fail-on", "error", "minimum severity that causes exit code 1: error, warning, info, never")
		ignoreFlag    = fs.String("ignore", "", "comma-separated rule IDs to ignore (e.g. MCP008,MCP019)")
		listRulesFlag = fs.Bool("list-rules", false, "list all built-in rules and exit")
		noColorFlag   = fs.Bool("no-color", false, "disable ANSI colors in text output")
		versionFlag   = fs.Bool("version", false, "print version and exit")
	)

	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "Usage: mcplint [flags] [file|dir|- ...]")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}

	if *versionFlag {
		_, _ = fmt.Fprintf(stdout, "mcplint %s\n", version)
		return exitOK
	}

	if *listRulesFlag {
		if err := writeRuleList(stdout, rules.All()); err != nil {
			_, _ = fmt.Fprintf(stderr, "mcplint: write rules: %v\n", err)
			return exitError
		}
		return exitOK
	}

	outFormat := strings.ToLower(strings.TrimSpace(*formatFlag))
	switch outFormat {
	case "text", "json", "sarif":
	default:
		_, _ = fmt.Fprintf(stderr, "mcplint: invalid --format %q (expected text, json, or sarif)\n", *formatFlag)
		return exitError
	}

	threshold, ok := parseFailOn(*failOnFlag)
	if !ok {
		_, _ = fmt.Fprintf(stderr, "mcplint: invalid --fail-on %q (expected error, warning, info, or never)\n", *failOnFlag)
		return exitError
	}

	readStdin, fileTargets := splitStdinTargets(fs.Args())
	var files []string
	if !readStdin || len(fileTargets) > 0 {
		var err error
		files, err = discover.Find(fileTargets)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "mcplint: %v\n", err)
			return exitError
		}
	}

	cfg, err := loadConfig(*configFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "mcplint: %v\n", err)
		return exitError
	}
	if extra := parseIgnoreFlag(*ignoreFlag); len(extra) > 0 {
		cfg.Ignore = append(cfg.Ignore, extra...)
	}

	runner := rules.NewRunner(rules.All()...).WithConfig(cfg)
	var findings []rules.Finding
	checkedCount := len(files)

	if readStdin {
		data, err := io.ReadAll(stdin)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "mcplint: read stdin: %v\n", err)
			return exitError
		}
		parsed, err := parser.Parse("<stdin>", data)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "mcplint: %v\n", err)
			return exitError
		}
		findings = append(findings, runner.Run(parsed)...)
		checkedCount++
	}

	for _, path := range files {
		parsed, err := parser.ParseFile(path)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "mcplint: %v\n", err)
			return exitError
		}
		findings = append(findings, runner.Run(parsed)...)
	}

	if err := writeOutput(stdout, outFormat, findings, runner.Rules(), *noColorFlag, checkedCount); err != nil {
		_, _ = fmt.Fprintf(stderr, "mcplint: write output: %v\n", err)
		return exitError
	}

	if shouldFail(findings, threshold) {
		return exitFindings
	}
	return exitOK
}

func loadConfig(path string) (*config.Config, error) {
	if path != "" {
		return config.LoadFile(path)
	}
	cfg, err := config.LoadFile(".mcplint.yaml")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &config.Config{}, nil
		}
		return nil, err
	}
	return cfg, nil
}

func parseFailOn(raw string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "error":
		return rules.SeverityError.Rank(), true
	case "warning":
		return rules.SeverityWarning.Rank(), true
	case "info":
		return rules.SeverityInfo.Rank(), true
	case "never":
		return 0, true
	default:
		return 0, false
	}
}

func shouldFail(findings []rules.Finding, threshold int) bool {
	if threshold == 0 {
		return false
	}
	for _, f := range findings {
		if f.Severity.Rank() >= threshold {
			return true
		}
	}
	return false
}

func writeOutput(w io.Writer, outFormat string, findings []rules.Finding, allRules []rules.Rule, noColor bool, checkedCount int) error {
	switch outFormat {
	case "text":
		if len(findings) == 0 {
			return writeCleanTextSummary(w, checkedCount)
		}
		return format.WriteText(w, findings, useColor(w, noColor))
	case "json":
		return format.WriteJSON(w, findings)
	case "sarif":
		return format.WriteSARIF(w, findings, allRules, version)
	default:
		return fmt.Errorf("unsupported format %q", outFormat)
	}
}

func writeCleanTextSummary(w io.Writer, checkedCount int) error {
	if checkedCount == 0 {
		_, err := fmt.Fprintln(w, "No MCP config files found.")
		return err
	}
	if checkedCount == 1 {
		_, err := fmt.Fprintln(w, "Checked 1 file: no issues found.")
		return err
	}
	_, err := fmt.Fprintf(w, "Checked %d files: no issues found.\n", checkedCount)
	return err
}

func writeRuleList(w io.Writer, allRules []rules.Rule) error {
	for _, r := range allRules {
		if _, err := fmt.Fprintf(w, "%-6s  %-7s  %s\n", r.ID(), r.DefaultSeverity(), r.Description()); err != nil {
			return err
		}
	}
	return nil
}

func splitStdinTargets(targets []string) (readStdin bool, fileTargets []string) {
	for _, t := range targets {
		if t == "-" {
			readStdin = true
			continue
		}
		fileTargets = append(fileTargets, t)
	}
	return readStdin, fileTargets
}

func parseIgnoreFlag(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if id := strings.ToUpper(strings.TrimSpace(part)); id != "" {
			out = append(out, id)
		}
	}
	return out
}

func useColor(w io.Writer, noColor bool) bool {
	if noColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
