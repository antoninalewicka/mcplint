package rules

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP009 warns when an MCP server invokes a shell command wrapper (e.g. sh -c, bash -c, cmd /c).
type MCP009 struct{}

// ID returns the rule identifier.
func (MCP009) ID() string { return "MCP009" }

// Description returns a short summary of the rule.
func (MCP009) Description() string {
	return "Avoid wrapping MCP server commands in interactive shell invocations (sh -c, bash -c, cmd /c)"
}

// DefaultSeverity returns the default severity for MCP009.
func (MCP009) DefaultSeverity() Severity { return SeverityWarning }

// Check inspects servers for shell wrapper invocations.
func (MCP009) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		shell, flag := detectShellWrapper(srv.Command, srv.Args)
		if shell == "" {
			continue
		}
		findings = append(findings, Finding{
			Message: fmt.Sprintf("server %q invokes shell wrapper %q (%s)", srv.Name, shell, flag),
			Hint:    "Invoke the MCP server executable directly via command and args instead of a shell string",
			Server:  srv.Name,
			Line:    srv.Line,
		})
	}
	return findings
}

func detectShellWrapper(command string, args []string) (string, string) {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	base = strings.TrimSuffix(base, ".exe")

	switch base {
	case "sh", "bash", "zsh", "dash", "ash", "fish":
		for _, arg := range args {
			if arg == "--" {
				break
			}
			if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg[1:], "c") {
				return base, arg
			}
		}
	case "cmd":
		for _, arg := range args {
			lower := strings.ToLower(arg)
			if lower == "/c" || lower == "/k" {
				return base, arg
			}
		}
	case "powershell", "pwsh":
		for _, arg := range args {
			lower := strings.ToLower(arg)
			if lower == "-c" || lower == "-command" || lower == "-enc" || lower == "-encodedcommand" {
				return base, arg
			}
		}
	}
	return "", ""
}
