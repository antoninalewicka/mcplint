package rules

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP009 warns when an MCP server invokes a shell command wrapper or inline code execution flag.
type MCP009 struct{}

// ID returns the rule identifier.
func (MCP009) ID() string { return "MCP009" }

// Description returns a short summary of the rule.
func (MCP009) Description() string {
	return "Avoid wrapping MCP server commands in shell invocations or inline code execution flags"
}

// DefaultSeverity returns the default severity for MCP009.
func (MCP009) DefaultSeverity() Severity { return SeverityWarning }

// Check inspects servers for shell wrapper and inline-exec invocations.
func (MCP009) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		cmd, flag, kind := detectInlineExecution(srv.Command, srv.Args)
		if cmd == "" {
			continue
		}
		findings = append(findings, Finding{
			Message: fmt.Sprintf("server %q invokes %s %q (%s)", srv.Name, kind, cmd, flag),
			Hint:    "Invoke the MCP server executable or script directly via command and args instead of an inline command string",
			Server:  srv.Name,
			Line:    srv.Line,
		})
	}
	return findings
}

func detectInlineExecution(command string, args []string) (cmd, flag, kind string) {
	command, args = unwrapCommand(command, args)
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	base = strings.TrimSuffix(base, ".exe")
	base = strings.TrimSuffix(base, ".cmd")

	switch {
	case base == "sh" || base == "bash" || base == "zsh" || base == "dash" || base == "ash" || base == "fish":
		for _, arg := range args {
			if arg == "--" || !strings.HasPrefix(arg, "-") {
				break
			}
			if !strings.HasPrefix(arg, "--") && strings.Contains(arg[1:], "c") {
				return base, arg, "shell wrapper"
			}
		}
	case base == "cmd":
		for _, arg := range args {
			lower := strings.ToLower(arg)
			if lower == "/c" || lower == "/k" {
				return base, arg, "shell wrapper"
			}
		}
	case base == "powershell" || base == "pwsh":
		for _, arg := range args {
			lower := strings.ToLower(arg)
			if lower == "-c" || lower == "-command" || lower == "-enc" || lower == "-encodedcommand" {
				return base, arg, "shell wrapper"
			}
		}
	case base == "npx":
		if f := findLeadingFlag(args, []string{"-c", "--call"}, []string{"-p", "--package"}); f != "" {
			return base, f, "inline execution"
		}
	case base == "node":
		if f := findLeadingFlag(args, []string{"-e", "--eval", "-p", "--print"}, []string{"-r", "--require", "--import", "--loader"}); f != "" {
			return base, f, "inline execution"
		}
	case base == "bun":
		if f := findLeadingFlag(args, []string{"-e", "--eval", "-p", "--print"}, []string{"-c", "--config", "--cwd", "--env-file", "-r", "--preload"}); f != "" {
			return base, f, "inline execution"
		}
	case base == "deno":
		if len(args) > 0 && args[0] == "eval" {
			return base, "eval", "inline execution"
		}
	case base == "python" || strings.HasPrefix(base, "python3"):
		if f := findLeadingFlag(args, []string{"-c"}, []string{"-m", "-W", "-X"}); f != "" {
			return base, f, "inline execution"
		}
	case base == "ruby":
		if f := findLeadingFlag(args, []string{"-e"}, []string{"-r", "-I", "-C"}); f != "" {
			return base, f, "inline execution"
		}
	case base == "perl":
		if f := findLeadingFlag(args, []string{"-e", "-E"}, []string{"-I", "-M"}); f != "" {
			return base, f, "inline execution"
		}
	case base == "php":
		if f := findLeadingFlag(args, []string{"-r"}, []string{"-c", "-d", "-f"}); f != "" {
			return base, f, "inline execution"
		}
	}
	return "", "", ""
}

// findLeadingFlag scans flags before the first positional argument (or "--"),
// skipping known value-taking flags so arguments to the target script/package are ignored.
func findLeadingFlag(args, targets, skipWithValue []string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") {
			return ""
		}
		for _, target := range targets {
			if arg == target || strings.HasPrefix(arg, target+"=") {
				return target
			}
		}
		if matchesAny(arg, skipWithValue) && i+1 < len(args) {
			i++
		}
	}
	return ""
}

func matchesAny(val string, list []string) bool {
	for _, item := range list {
		if val == item {
			return true
		}
	}
	return false
}
