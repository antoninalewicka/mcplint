package rules

import (
	"fmt"
	"path"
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
	"/":                     true,
	"~":                     true,
	"$HOME":                 true,
	"${HOME}":               true,
	"%USERPROFILE%":         true,
	"%SYSTEMROOT%":          true,
	"%WINDIR%":              true,
	"%HOMEDRIVE%%HOMEPATH%": true,
	"/etc":                  true,
	"/root":                 true,
	"/Users":                true,
	"/home":                 true,
	"/var":                  true,
}

var broadWindowsPaths = map[string]bool{
	"c:/users":   true,
	"c:/windows": true,
}

// Check inspects server arguments for overly broad or sensitive filesystem paths.
func (MCP006) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		cmd, args := unwrapCommand(srv.Command, srv.Args)
		isContainer := normalizeContainerCLI(cmd) != ""
		for i := 0; i < len(args); i++ {
			arg := args[i]
			// Container volume/mount specs are checked by MCP007 and MCP012.
			if isContainer {
				if _, consumed, ok := extractContainerMountSource(args, i); ok {
					i += consumed
					continue
				}
			}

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
				continue
			}
			if isSensitiveArgPath(candidate) {
				findings = append(findings, Finding{
					Message: fmt.Sprintf("server %q exposes sensitive host path %q", srv.Name, candidate),
					Hint:    "Do not pass credential directories or system files to MCP server arguments",
					Server:  srv.Name,
					Line:    srv.Line,
				})
			}
		}
	}
	return findings
}

func isBroadPath(raw string) bool {
	p := normalizeCandidatePath(raw)
	if p == "" {
		return false
	}
	if isWindowsDriveRoot(p) {
		return true
	}
	if strings.HasPrefix(p, "/") {
		p = path.Clean(p)
	} else {
		p = strings.TrimRight(p, `/\`)
	}
	if broadPaths[p] || broadPaths[strings.ToUpper(p)] {
		return true
	}
	normWin := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	return broadWindowsPaths[normWin]
}

func isSensitiveArgPath(raw string) bool {
	p := normalizeCandidatePath(raw)
	if p == "" || strings.ContainsAny(p, ",=") {
		return false
	}
	// Skip host:container mount specs and non-file URLs (allow Windows drive letter C:\...).
	if idx := strings.IndexByte(p, ':'); idx != -1 {
		if idx != 1 || !isASCIIAlpha(p[0]) || strings.Contains(p[2:], ":") {
			return false
		}
	}
	return isSensitiveHostMount(p)
}

func normalizeCandidatePath(raw string) string {
	p := strings.TrimSpace(raw)
	if len(p) >= len("file://") && strings.EqualFold(p[:len("file://")], "file://") {
		rest := p[len("file://"):]
		if len(rest) >= len("localhost/") && strings.EqualFold(rest[:len("localhost/")], "localhost/") {
			rest = rest[len("localhost"):]
		}
		p = rest
	}
	return p
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func isWindowsDriveRoot(p string) bool {
	if len(p) < 2 || len(p) > 3 {
		return false
	}
	if !isASCIIAlpha(p[0]) || p[1] != ':' {
		return false
	}
	return len(p) == 2 || p[2] == '\\' || p[2] == '/'
}
