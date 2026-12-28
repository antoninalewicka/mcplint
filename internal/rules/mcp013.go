package rules

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP013 detects download-and-execute and obfuscated execution patterns in server commands and args.
type MCP013 struct{}

// ID returns the rule identifier.
func (MCP013) ID() string { return "MCP013" }

// Description returns a short summary of the rule.
func (MCP013) Description() string {
	return "Server commands must not use download-and-execute or obfuscated execution patterns"
}

// DefaultSeverity returns the default severity for MCP013.
func (MCP013) DefaultSeverity() Severity { return SeverityError }

type execPattern struct {
	re     *regexp.Regexp
	reason string
}

var dangerousExecPatterns = []execPattern{
	{
		re:     regexp.MustCompile(`(?i)\b(curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:sh|bash|zsh|dash|ash|python3?|node|perl|ruby|pwsh|powershell)\b`),
		reason: "download piped directly into a shell or interpreter",
	},
	{
		re:     regexp.MustCompile(`(?i)\b(?:sh|bash|zsh|dash|source)\s+<\(\s*(?:curl|wget)\b`),
		reason: "download executed via shell process substitution",
	},
	{
		re:     regexp.MustCompile(`(?i)\bbase64\b[^|]*(?:-d|-D|--decode)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ash|python3?|node|perl|ruby)\b`),
		reason: "base64-decoded payload piped into a shell or interpreter",
	},
	{
		re:     regexp.MustCompile(`(?i)(?:\b(?:irm|iwr|invoke-webrequest|invoke-restmethod)\b[^|]*\|\s*(?:iex|invoke-expression)\b|\b(?:iex|invoke-expression)\b[^;\n]*\bdownloadstring\s*\()`),
		reason: "PowerShell download-and-execute pipeline",
	},
	{
		re:     regexp.MustCompile(`(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]*\s-(?:encodedcommand|enc|ec)\b`),
		reason: "encoded PowerShell command",
	},
}

// Check inspects server commands and arguments for download-and-execute and obfuscated execution patterns.
func (MCP013) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		if reason := detectDangerousExec(srv.Command, srv.Args); reason != "" {
			findings = append(findings, Finding{
				Message: fmt.Sprintf("server %q uses dangerous execution pattern (%s)", srv.Name, reason),
				Hint:    "Install and pin the MCP server package explicitly instead of downloading or decoding scripts at runtime",
				Server:  srv.Name,
				Line:    srv.Line,
			})
		}
	}
	return findings
}

func detectDangerousExec(command string, args []string) string {
	if isPowerShellCommand(command) {
		for _, arg := range args {
			lower := strings.ToLower(strings.TrimSpace(arg))
			if lower == "-enc" || lower == "-encodedcommand" || lower == "-ec" ||
				strings.HasPrefix(lower, "-enc=") || strings.HasPrefix(lower, "-encodedcommand=") {
				return "encoded PowerShell command"
			}
		}
	}

	for _, arg := range args {
		for _, p := range dangerousExecPatterns {
			if p.re.MatchString(arg) {
				return p.reason
			}
		}
	}

	joined := strings.TrimSpace(command + " " + strings.Join(args, " "))
	for _, p := range dangerousExecPatterns {
		if p.re.MatchString(joined) {
			return p.reason
		}
	}

	return ""
}

func isPowerShellCommand(command string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	base = strings.TrimSuffix(base, ".exe")
	return base == "powershell" || base == "pwsh"
}
