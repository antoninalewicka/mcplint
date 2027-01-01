package rules

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP014 detects insecure mcp-remote configurations (--allow-http, remote http:// URLs, or vulnerable versions <= 0.1.15).
type MCP014 struct{}

// ID returns the rule identifier.
func (MCP014) ID() string { return "MCP014" }

// Description returns a short summary of the rule.
func (MCP014) Description() string {
	return "mcp-remote must enforce HTTPS for remote endpoints and use a patched version (>= 0.1.16)"
}

// DefaultSeverity returns the default severity for MCP014.
func (MCP014) DefaultSeverity() Severity { return SeverityError }

// Check inspects servers invoking mcp-remote for TLS bypasses or vulnerable pinned versions.
func (MCP014) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		ok, ver, remoteArgs := parseMCPRemoteInvocation(srv.Command, srv.Args)
		if !ok {
			continue
		}

		if ver != "" && isVulnerableMCPRemoteVersion(ver) {
			findings = append(findings, Finding{
				Message: fmt.Sprintf("server %q pins vulnerable mcp-remote version %q (CVE-2025-6514)", srv.Name, ver),
				Hint:    "Upgrade mcp-remote to 0.1.16 or newer (e.g. mcp-remote@0.1.16)",
				Server:  srv.Name,
				Line:    srv.Line,
			})
		}

		allowHTTP := false
		var remoteHTTPURL string
		hasAnyURL := false
		allURLsLoopback := true

		for _, arg := range remoteArgs {
			if arg == "--allow-http" {
				allowHTTP = true
				continue
			}
			raw := extractURL(arg)
			if raw == "" {
				continue
			}
			u, err := url.Parse(raw)
			if err != nil || u.Hostname() == "" {
				continue
			}
			hasAnyURL = true
			if !isLoopbackHost(u.Hostname()) {
				allURLsLoopback = false
				if strings.EqualFold(u.Scheme, "http") && remoteHTTPURL == "" {
					remoteHTTPURL = raw
				}
			}
		}

		switch {
		case allowHTTP && (!hasAnyURL || !allURLsLoopback):
			findings = append(findings, Finding{
				Message: fmt.Sprintf("server %q invokes mcp-remote with --allow-http, disabling TLS enforcement", srv.Name),
				Hint:    "Use an https:// endpoint and remove --allow-http from mcp-remote arguments",
				Server:  srv.Name,
				Line:    srv.Line,
			})
		case remoteHTTPURL != "":
			findings = append(findings, Finding{
				Message: fmt.Sprintf("server %q passes unencrypted remote http:// URL %q to mcp-remote", srv.Name, remoteHTTPURL),
				Hint:    "Use https:// instead of http:// for remote mcp-remote endpoints",
				Server:  srv.Name,
				Line:    srv.Line,
			})
		}
	}
	return findings
}

func parseMCPRemoteInvocation(command string, args []string) (isMCPRemote bool, version string, remoteArgs []string) {
	command, args = unwrapCommand(command, args)
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	base = strings.TrimSuffix(base, ".exe")
	base = strings.TrimSuffix(base, ".cmd")

	if base == "mcp-remote" {
		return true, "", args
	}

	runner, rest := resolveRunner(command, args)
	if runner == "" {
		return false, "", nil
	}

	for i, arg := range rest {
		pkg := strings.TrimPrefix(arg, "npm:")
		pkg = strings.TrimPrefix(pkg, "--package=")
		pkg = strings.TrimPrefix(pkg, "-p=")

		if pkg == "mcp-remote" {
			return true, "", rest[i+1:]
		}
		if ver, ok := strings.CutPrefix(pkg, "mcp-remote@"); ok {
			return true, ver, rest[i+1:]
		}
	}
	return false, "", nil
}

// isVulnerableMCPRemoteVersion reports whether ver is <= 0.1.15 (CVE-2025-6514).
func isVulnerableMCPRemoteVersion(ver string) bool {
	clean := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if core, _, ok := strings.Cut(clean, "-"); ok {
		clean = core
	}
	parts := strings.Split(clean, ".")
	if len(parts) < 2 {
		return false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return false
	}
	patch := 0
	if len(parts) >= 3 {
		patch, err = strconv.Atoi(parts[2])
		if err != nil {
			return false
		}
	}
	return major == 0 && (minor == 0 || (minor == 1 && patch <= 15))
}
