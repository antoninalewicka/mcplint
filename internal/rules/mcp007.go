package rules

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP007 detects dangerous execution flags such as --privileged, --allow-all, --no-sandbox, and root volume mounts.
type MCP007 struct{}

// ID returns the rule identifier.
func (MCP007) ID() string { return "MCP007" }

// Description returns a short summary of the rule.
func (MCP007) Description() string {
	return "MCP server arguments must not disable sandboxing or grant privileged host access"
}

// DefaultSeverity returns the default severity for MCP007.
func (MCP007) DefaultSeverity() Severity { return SeverityError }

var dangerousFlags = map[string]bool{
	"--privileged":                true,
	"--allow-all":                 true,
	"--no-sandbox":                true,
	"--disable-sandbox":           true,
	"--disable-web-security":      true,
	"--ignore-certificate-errors": true,
	"--allow-insecure":            true,
	"--yolo":                      true,
}

// Check inspects server arguments for dangerous privilege-escalation or sandbox-disabling flags.
func (MCP007) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		cmd, args := unwrapCommand(srv.Command, srv.Args)
		for i := 0; i < len(args); i++ {
			arg := args[i]

			if isDangerousFlag(cmd, arg) {
				findings = append(findings, dangerousFlagFinding(srv, arg))
				continue
			}

			if hostPath, consumed, ok := extractContainerMountSource(args, i); ok {
				if isBroadPath(hostPath) {
					mountDesc := args[i]
					if consumed > 0 && i+1 < len(args) {
						mountDesc = args[i+1]
					}
					findings = append(findings, dangerousFlagFinding(srv, mountDesc))
				}
				i += consumed
			}
		}
	}
	return findings
}

func dangerousFlagFinding(srv parser.Server, flag string) Finding {
	return Finding{
		Message: fmt.Sprintf("server %q uses dangerous execution flag %q", srv.Name, flag),
		Hint:    "Remove privileged or sandbox-disabling flags and mount only scoped project directories",
		Server:  srv.Name,
		Line:    srv.Line,
	}
}

func isDangerousFlag(cmd, arg string) bool {
	trimmed := strings.TrimSpace(arg)
	if trimmed == "-A" && isDenoCommand(cmd) {
		return true
	}
	flag, val, hasVal := strings.Cut(strings.ToLower(trimmed), "=")
	if !dangerousFlags[flag] && !strings.HasPrefix(flag, "--dangerously-") {
		return false
	}
	if hasVal && (val == "false" || val == "0") {
		return false
	}
	return true
}

func isDenoCommand(cmd string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(cmd)))
	base = strings.TrimSuffix(base, ".exe")
	return base == "deno"
}

func extractVolumeSpec(args []string, idx int) (string, bool) {
	arg := args[idx]
	if arg == "-v" || arg == "--volume" {
		if idx+1 < len(args) {
			return args[idx+1], true
		}
		return "", false
	}
	if after, ok := strings.CutPrefix(arg, "--volume="); ok {
		return after, true
	}
	if after, ok := strings.CutPrefix(arg, "-v="); ok {
		return after, true
	}
	return "", false
}

func splitVolumeSource(spec string) (string, bool) {
	// Handle Windows drive prefix like C:\:/workspace without splitting on the drive colon.
	if len(spec) >= 3 && isASCIIAlpha(spec[0]) && spec[1] == ':' {
		idx := strings.IndexByte(spec[2:], ':')
		if idx == -1 {
			return "", false
		}
		return spec[:2+idx], true
	}
	hostPath, _, ok := strings.Cut(spec, ":")
	return hostPath, ok
}
