package rules

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP004 detects unencrypted http:// URLs pointing to non-localhost hosts.
type MCP004 struct{}

// ID returns the rule identifier.
func (MCP004) ID() string { return "MCP004" }

// Description returns a short summary of the rule.
func (MCP004) Description() string {
	return "Remote MCP server URLs must use https:// instead of plaintext http://"
}

// DefaultSeverity returns the default severity for MCP004.
func (MCP004) DefaultSeverity() Severity { return SeverityError }

// Check inspects server URLs for unencrypted remote http:// endpoints.
func (MCP004) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		rawURL := strings.TrimSpace(srv.URL)
		if rawURL == "" {
			continue
		}
		u, err := url.Parse(rawURL)
		if err != nil || !strings.EqualFold(u.Scheme, "http") {
			continue
		}
		host := u.Hostname()
		if host == "" || isLoopbackHost(host) {
			continue
		}
		findings = append(findings, Finding{
			Message: fmt.Sprintf("server %q uses unencrypted http:// URL %q", srv.Name, rawURL),
			Hint:    "Use https:// for remote MCP servers to protect credentials and tool payloads in transit",
			Server:  srv.Name,
			Line:    srv.Line,
		})
	}
	return findings
}

func isLoopbackHost(host string) bool {
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	if ip := net.ParseIP(lower); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}
