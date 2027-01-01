package rules

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP010 detects dangerous environment variables that disable TLS verification or inject dynamic code.
type MCP010 struct{}

// ID returns the rule identifier.
func (MCP010) ID() string { return "MCP010" }

// Description returns a short summary of the rule.
func (MCP010) Description() string {
	return "Server env must not disable TLS verification or inject dynamic code or libraries"
}

// DefaultSeverity returns the default severity for MCP010.
func (MCP010) DefaultSeverity() Severity { return SeverityError }

// Check inspects server env maps for dangerous TLS-bypass or code-injection variables.
func (MCP010) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		for _, key := range slices.Sorted(maps.Keys(srv.Env)) {
			val := strings.TrimSpace(srv.Env[key])
			if val == "" {
				continue
			}
			if reason, hint, sev, bad := inspectEnvVar(key, val); bad {
				findings = append(findings, Finding{
					Severity: sev,
					Message:  fmt.Sprintf("server %q sets dangerous environment variable %s (%s)", srv.Name, key, reason),
					Hint:     hint,
					Server:   srv.Name,
					Line:     srv.Line,
				})
			}
		}
	}
	return findings
}

func inspectEnvVar(key, val string) (reason, hint string, sev Severity, bad bool) {
	upper := strings.ToUpper(key)
	lowerVal := strings.ToLower(val)

	switch upper {
	case "NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY":
		if isFalsyFlag(lowerVal) {
			return "disables TLS certificate verification",
				"Remove this variable and configure a trusted CA bundle (e.g. NODE_EXTRA_CA_CERTS or REQUESTS_CA_BUNDLE) instead",
				SeverityError,
				true
		}
	case "GIT_SSL_NO_VERIFY", "CURL_INSECURE":
		if isTruthyFlag(lowerVal) {
			return "disables TLS certificate verification",
				"Remove this variable and trust the required CA certificate instead of bypassing TLS verification",
				SeverityError,
				true
		}
	case "LD_PRELOAD", "DYLD_INSERT_LIBRARIES":
		return "injects shared libraries into the server process",
			"Remove library preloading variables to prevent arbitrary code execution",
			SeverityError,
			true
	case "BASH_ENV":
		return "executes an arbitrary script on non-interactive shell startup",
			"Remove BASH_ENV from server env to prevent hidden code execution",
			SeverityError,
			true
	case "NODE_OPTIONS":
		if hasNodeCodeInjectionFlag(val) {
			return "preloads code into Node.js via NODE_OPTIONS",
				"Remove --require, -r, --import, or --loader flags from NODE_OPTIONS",
				SeverityError,
				true
		}
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
		if !isDynamicReference(val) {
			return "routes server traffic through a hardcoded proxy",
				"Remove hardcoded proxy URLs from committed configs or reference ${HTTP_PROXY}/${HTTPS_PROXY} from the host environment",
				SeverityWarning,
				true
		}
	}
	return "", "", "", false
}

func isFalsyFlag(v string) bool {
	return v == "0" || v == "false" || v == "no"
}

func isTruthyFlag(v string) bool {
	return v == "1" || v == "true" || v == "yes"
}

var nodeInjectionPrefixes = []string{
	"--require=",
	"--import=",
	"--loader=",
	"--experimental-loader=",
}

func hasNodeCodeInjectionFlag(val string) bool {
	for _, tok := range strings.Fields(val) {
		switch tok {
		case "-r", "--require", "--import", "--loader", "--experimental-loader":
			return true
		}
		for _, prefix := range nodeInjectionPrefixes {
			if strings.HasPrefix(tok, prefix) {
				return true
			}
		}
	}
	return false
}
