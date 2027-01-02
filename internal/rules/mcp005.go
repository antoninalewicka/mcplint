package rules

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP005 detects references to cloud instance metadata endpoints (SSRF risk).
type MCP005 struct{}

// ID returns the rule identifier.
func (MCP005) ID() string { return "MCP005" }

// Description returns a short summary of the rule.
func (MCP005) Description() string {
	return "MCP server configuration must not reference cloud metadata endpoints"
}

// DefaultSeverity returns the default severity for MCP005.
func (MCP005) DefaultSeverity() Severity { return SeverityError }

var cloudMetadataHosts = []string{
	"169.254.169.254",
	"169.254.170.2",
	"::ffff:169.254.169.254",
	"::ffff:a9fe:a9fe",
	"fd00:ec2::254",
	"instance-data.ec2.internal",
	"metadata.google.internal",
	"metadata.goog",
	"100.100.100.200",
}

// Check inspects server URLs, args, env values, and headers for cloud metadata endpoints.
func (MCP005) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		if host := findMetadataHost(srv.URL); host != "" {
			findings = append(findings, metadataFinding(srv, "url", host))
		}
		for _, arg := range srv.Args {
			if host := findMetadataHost(arg); host != "" {
				findings = append(findings, metadataFinding(srv, "args", host))
			}
		}
		for _, key := range slices.Sorted(maps.Keys(srv.Env)) {
			if host := findMetadataHost(srv.Env[key]); host != "" {
				findings = append(findings, metadataFinding(srv, "env."+key, host))
			}
		}
		for _, key := range slices.Sorted(maps.Keys(srv.Headers)) {
			if host := findMetadataHost(srv.Headers[key]); host != "" {
				findings = append(findings, metadataFinding(srv, "headers."+key, host))
			}
		}
	}
	return findings
}

func metadataFinding(srv parser.Server, location, host string) Finding {
	return Finding{
		Message: fmt.Sprintf("server %q references cloud metadata endpoint %q in %s", srv.Name, host, location),
		Hint:    "Remove cloud metadata addresses to prevent SSRF and cloud credential theft",
		Server:  srv.Name,
		Line:    srv.Line,
	}
}

func findMetadataHost(value string) string {
	raw := strings.TrimSpace(value)
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		h := strings.ToLower(u.Hostname())
		for _, meta := range cloudMetadataHosts {
			if h == meta {
				return meta
			}
		}
	}
	lower := strings.ToLower(raw)
	for _, meta := range cloudMetadataHosts {
		if strings.Contains(lower, meta) {
			return meta
		}
	}
	return ""
}
