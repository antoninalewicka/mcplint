package rules

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP017 warns when an MCP server executes a relative or repo-local script/binary path.
type MCP017 struct{}

// ID returns the rule identifier.
func (MCP017) ID() string { return "MCP017" }

// Description returns a short summary of the rule.
func (MCP017) Description() string {
	return "Avoid executing relative or repo-local scripts/binaries from committed MCP configs"
}

// DefaultSeverity returns the default severity for MCP017.
func (MCP017) DefaultSeverity() Severity { return SeverityWarning }

var scriptInterpreters = map[string]bool{
	"node":       true,
	"python":     true,
	"sh":         true,
	"bash":       true,
	"zsh":        true,
	"dash":       true,
	"ruby":       true,
	"perl":       true,
	"php":        true,
	"pwsh":       true,
	"powershell": true,
	"bun":        true,
	"tsx":        true,
	"ts-node":    true,
}

// Check inspects server commands and interpreter script arguments for relative or workspace-local paths.
func (MCP017) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		unwrappedCmd, unwrappedArgs := unwrapCommand(srv.Command, srv.Args)
		cmd := strings.TrimSpace(unwrappedCmd)
		if cmd == "" {
			continue
		}
		if isRelativeOrRepoPath(cmd) {
			findings = append(findings, Finding{
				Message: fmt.Sprintf("server %q executes relative/repo-local command %q", srv.Name, cmd),
				Hint:    "Install a pinned package or system binary instead of executing a repo-local path from a committed config",
				Server:  srv.Name,
				Line:    srv.Line,
			})
			continue
		}

		if script := findInterpreterLocalScript(cmd, unwrappedArgs); script != "" {
			findings = append(findings, Finding{
				Message: fmt.Sprintf("server %q executes relative/repo-local script %q via %s", srv.Name, script, filepath.Base(cmd)),
				Hint:    "Verify repo-local scripts before running an untrusted repository's MCP config, or install a pinned package",
				Server:  srv.Name,
				Line:    srv.Line,
			})
		}
	}
	return findings
}

func isRelativeOrRepoPath(p string) bool {
	if strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") ||
		strings.HasPrefix(p, `.\`) || strings.HasPrefix(p, `..\`) {
		return true
	}
	lower := strings.ToLower(p)
	return strings.HasPrefix(lower, "${workspacefolder}/") ||
		strings.HasPrefix(lower, `${workspacefolder}\`) ||
		strings.HasPrefix(lower, "${workspaceroot}/") ||
		strings.HasPrefix(lower, `${workspaceroot}\`)
}

func isScriptInterpreter(cmd string) bool {
	base := strings.ToLower(filepath.Base(cmd))
	base = strings.TrimSuffix(base, ".exe")
	base = strings.TrimSuffix(base, ".cmd")
	return scriptInterpreters[base] || strings.HasPrefix(base, "python3")
}

func findInterpreterLocalScript(cmd string, args []string) string {
	if !isScriptInterpreter(cmd) {
		return ""
	}
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" || arg == "--" {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			// Execution flags (-m module, -c/-e inline code) mean subsequent args belong to the module/code.
			if arg == "-m" || arg == "-c" || arg == "-e" || arg == "--eval" || arg == "-p" || arg == "--print" {
				return ""
			}
			// Skip common interpreter flags that consume the next argument.
			if (arg == "-r" || arg == "--require" || arg == "--import" || arg == "--loader" || arg == "-f") && i+1 < len(args) {
				i++
			}
			continue
		}
		if isRelativeOrRepoPath(arg) {
			return arg
		}
		return ""
	}
	return ""
}
