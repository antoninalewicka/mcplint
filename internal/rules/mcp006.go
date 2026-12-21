package rules

import (
	"fmt"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP006 detects overly broad filesystem paths passed to MCP server arguments.
type MCP006 struct{}

// ID returns the rule identifier.
func (MCP006) ID() string { return "MCP006" }

// Description returns a short summary of the rule.
func (MCP006) Description() string {
	return "MCP server arguments must not expose root, home, or system-wide directories"
}

// DefaultSeverity returns the default severity for MCP006.
func (MCP006) DefaultSeverity() Severity { return SeverityError }

var broadPaths = map[string]bool{
	"/":             true,
	"~":             true,
	"$HOME":         true,
	"${HOME}":       true,
	"%USERPROFILE%": true,
	"/etc":          true,
	"/root":         true,
	"/Users":        true,
	"/home":         true,
	"/var":          true,
}

// Check inspects server arguments for overly broad filesystem paths.
func (MCP006) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		for _, arg := range srv.Args {
			candidate := arg
			if strings.HasPrefix(arg, "-") {
				if _, val, ok := strings.Cut(arg, "="); ok {
					candidate = val
				} else {
					continue
				}
			}
			if isBroadPath(candidate) {
				findings = append(findings, Finding{
					Message: fmt.Sprintf("server %q exposes overly broad filesystem path %q", srv.Name, candidate),
					Hint:    "Scope filesystem access to a dedicated project or workspace subdirectory",
					Server:  srv.Name,
					Line:    srv.Line,
				})
			}
		}
	}
	return findings
}

func isBroadPath(raw string) bool {
	p := strings.TrimSpace(raw)
	if p == "" {
		return false
	}
	if isWindowsDriveRoot(p) {
		return true
	}
	if p != "/" {
		p = strings.TrimRight(p, `/\`)
	}
	return broadPaths[p]
}

func isWindowsDriveRoot(p string) bool {
	if len(p) < 2 || len(p) > 3 {
		return false
	}
	drive := p[0]
	if (drive < 'A' || drive > 'Z') && (drive < 'a' || drive > 'z') {
		return false
	}
	if p[1] != ':' {
		return false
	}
	return len(p) == 2 || p[2] == '\\' || p[2] == '/'
}
