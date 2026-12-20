package rules

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP001 detects unpinned package runners (npx, uvx, bunx) without an exact version.
type MCP001 struct{}

// ID returns the rule identifier.
func (MCP001) ID() string { return "MCP001" }

// Description returns a short summary of the rule.
func (MCP001) Description() string {
	return "Package runner (npx/uvx/bunx) must pin an exact package version"
}

// DefaultSeverity returns the default severity for MCP001.
func (MCP001) DefaultSeverity() Severity { return SeverityError }

// Check inspects servers for unpinned npx, uvx, or bunx package executions.
func (MCP001) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		cmd := normalizeRunner(srv.Command)
		if cmd == "" {
			continue
		}
		pkg := extractRunnerPackage(cmd, srv.Args)
		if pkg == "" || isLocalPath(pkg) || isPinnedPackage(cmd, pkg) {
			continue
		}
		findings = append(findings, Finding{
			Message: fmt.Sprintf("server %q runs unpinned package %q via %s", srv.Name, pkg, cmd),
			Hint:    "Pin an exact version (e.g. pkg@1.2.3 or pkg==1.2.3) to prevent supply-chain drift",
			Server:  srv.Name,
			Line:    srv.Line,
		})
	}
	return findings
}

func normalizeRunner(command string) string {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	base = strings.TrimSuffix(base, ".exe")
	base = strings.TrimSuffix(base, ".cmd")
	switch base {
	case "npx", "uvx", "bunx":
		return base
	default:
		return ""
	}
}

func extractRunnerPackage(cmd string, args []string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" && i+1 < len(args) {
			return args[i+1]
		}
		if cmd == "uvx" {
			if after, ok := strings.CutPrefix(arg, "--from="); ok {
				return after
			}
			if arg == "--from" && i+1 < len(args) {
				return args[i+1]
			}
		}
		if cmd == "npx" {
			if after, ok := strings.CutPrefix(arg, "--package="); ok {
				return after
			}
			if after, ok := strings.CutPrefix(arg, "-p="); ok {
				return after
			}
			if (arg == "-p" || arg == "--package") && i+1 < len(args) {
				return args[i+1]
			}
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		return arg
	}
	return ""
}

func isLocalPath(pkg string) bool {
	return strings.HasPrefix(pkg, "./") || strings.HasPrefix(pkg, "../") || strings.HasPrefix(pkg, "/")
}

func isPinnedPackage(cmd, pkg string) bool {
	if cmd == "uvx" {
		if _, ver, ok := strings.Cut(pkg, "=="); ok {
			return isExactVersion(ver)
		}
	}

	atIdx := strings.LastIndex(pkg, "@")
	if atIdx <= 0 {
		return false
	}
	if strings.HasPrefix(pkg, "@") && !strings.Contains(pkg[:atIdx], "/") {
		return false
	}
	return isExactVersion(pkg[atIdx+1:])
}

func isExactVersion(ver string) bool {
	if len(ver) == 0 || ver[0] < '0' || ver[0] > '9' {
		return false
	}
	return !strings.ContainsAny(ver, "*xX")
}
