package rules

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP015 warns when an MCP server binds to a wildcard network interface (0.0.0.0, ::, or :PORT).
type MCP015 struct{}

// ID returns the rule identifier.
func (MCP015) ID() string { return "MCP015" }

// Description returns a short summary of the rule.
func (MCP015) Description() string {
	return "Avoid binding local MCP servers to wildcard interfaces (0.0.0.0, ::, :PORT)"
}

// DefaultSeverity returns the default severity for MCP015.
func (MCP015) DefaultSeverity() Severity { return SeverityWarning }

var bindFlags = map[string]bool{
	"--host":      true,
	"-H":          true,
	"--bind":      true,
	"-b":          true,
	"--listen":    true,
	"-l":          true,
	"--addr":      true,
	"--address":   true,
	"--http-host": true,
	"--sse-host":  true,
}

var bindEnvKeys = map[string]bool{
	"HOST":           true,
	"BIND":           true,
	"BIND_HOST":      true,
	"BIND_ADDR":      true,
	"BIND_ADDRESS":   true,
	"LISTEN":         true,
	"LISTEN_HOST":    true,
	"LISTEN_ADDR":    true,
	"LISTEN_ADDRESS": true,
	"SERVER_HOST":    true,
	"MCP_HOST":       true,
	"UVICORN_HOST":   true,
}

// Check inspects server args and env for wildcard network bind addresses.
func (MCP015) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		if match := detectWildcardBindInArgs(srv.Args); match != "" {
			findings = append(findings, Finding{
				Message: fmt.Sprintf("server %q binds to wildcard address %q in args", srv.Name, match),
				Hint:    "Bind to 127.0.0.1 or localhost instead of 0.0.0.0 / :: to avoid exposing the server on the LAN",
				Server:  srv.Name,
				Line:    srv.Line,
			})
		}

		for _, key := range slices.Sorted(maps.Keys(srv.Env)) {
			if !bindEnvKeys[strings.ToUpper(strings.TrimSpace(key))] {
				continue
			}
			val := strings.TrimSpace(srv.Env[key])
			if isWildcardBindValue(val) {
				findings = append(findings, Finding{
					Message: fmt.Sprintf("server %q binds to wildcard address %q in env.%s", srv.Name, val, key),
					Hint:    "Set the bind address to 127.0.0.1 or localhost instead of 0.0.0.0 / ::",
					Server:  srv.Name,
					Line:    srv.Line,
				})
			}
		}
	}
	return findings
}

func detectWildcardBindInArgs(args []string) string {
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if strings.Contains(arg, "://") {
			continue
		}
		if flag, val, hasEq := strings.Cut(arg, "="); hasEq {
			if bindFlags[flag] && isWildcardBindValue(val) {
				return arg
			}
			continue
		}
		if bindFlags[arg] && i+1 < len(args) {
			next := strings.TrimSpace(args[i+1])
			if isWildcardBindValue(next) {
				return arg + " " + next
			}
			i++
			continue
		}
		if isStandaloneWildcardAddr(arg) {
			return arg
		}
	}
	return ""
}

func isWildcardBindValue(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" {
		return false
	}
	switch v {
	case "0.0.0.0", "::", "[::]", "*":
		return true
	}
	if strings.HasPrefix(v, "0.0.0.0:") || strings.HasPrefix(v, "[::]:") || strings.HasPrefix(v, "*:") {
		return isPortSpec(v[strings.LastIndex(v, ":")+1:])
	}
	if strings.HasPrefix(v, ":") {
		return isPortSpec(v[1:])
	}
	return false
}

func isStandaloneWildcardAddr(arg string) bool {
	if strings.HasPrefix(arg, "0.0.0.0:") {
		rest := strings.TrimPrefix(arg, "0.0.0.0:")
		// Matches 0.0.0.0:8080 and Docker port mappings like 0.0.0.0:8080:8080.
		if port, _, ok := strings.Cut(rest, ":"); ok {
			return isPortSpec(port)
		}
		return isPortSpec(rest)
	}
	if strings.HasPrefix(arg, "[::]:") {
		rest := strings.TrimPrefix(arg, "[::]:")
		if port, _, ok := strings.Cut(rest, ":"); ok {
			return isPortSpec(port)
		}
		return isPortSpec(rest)
	}
	return false
}

func isPortSpec(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
