package rules

import (
	"fmt"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP012 detects sensitive container host mounts and disabled container isolation flags.
type MCP012 struct{}

// ID returns the rule identifier.
func (MCP012) ID() string { return "MCP012" }

// Description returns a short summary of the rule.
func (MCP012) Description() string {
	return "Container servers must not mount sensitive host paths or disable isolation"
}

// DefaultSeverity returns the default severity for MCP012.
func (MCP012) DefaultSeverity() Severity { return SeverityError }

var dangerousCaps = map[string]bool{
	"ALL":        true,
	"SYS_ADMIN":  true,
	"SYS_PTRACE": true,
	"NET_ADMIN":  true,
	"SYS_MODULE": true,
}

var sensitiveMountSuffixes = []string{
	"/docker.sock",
	"/podman.sock",
	"/.ssh",
	"/.aws",
	"/.kube",
	"/.gnupg",
	"/etc/shadow",
	"/etc/passwd",
	"/etc/docker",
}

// Check inspects docker and podman server arguments for sensitive mounts and host-isolation bypasses.
func (MCP012) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		cmd, args := unwrapCommand(srv.Command, srv.Args)
		if normalizeContainerCLI(cmd) == "" {
			continue
		}
		findings = append(findings, checkContainerArgs(srv, args)...)
	}
	return findings
}

func checkContainerArgs(srv parser.Server, args []string) []Finding {
	var findings []Finding
	for i := 0; i < len(args); i++ {
		if hostPath, consumed, ok := extractContainerMountSource(args, i); ok {
			if isSensitiveHostMount(hostPath) {
				findings = append(findings, Finding{
					Message: fmt.Sprintf("server %q mounts sensitive host path %q into container", srv.Name, hostPath),
					Hint:    "Do not mount container sockets or credential directories; pass only required project paths",
					Server:  srv.Name,
					Line:    srv.Line,
				})
			}
			i += consumed
			continue
		}

		if flagDesc, consumed, ok := checkContainerIsolationFlag(args, i); ok {
			findings = append(findings, Finding{
				Message: fmt.Sprintf("server %q disables container isolation with %q", srv.Name, flagDesc),
				Hint:    "Run containers as a non-root user with default namespaces, seccomp and minimal capabilities",
				Server:  srv.Name,
				Line:    srv.Line,
			})
			i += consumed
		}
	}
	return findings
}

func extractContainerMountSource(args []string, idx int) (hostPath string, consumed int, ok bool) {
	if spec, found := extractVolumeSpec(args, idx); found {
		src, hasColon := splitVolumeSource(spec)
		if !hasColon {
			return "", 0, false
		}
		if args[idx] == "-v" || args[idx] == "--volume" {
			return src, 1, true
		}
		return src, 0, true
	}

	var mountVal string
	if args[idx] == "--mount" && idx+1 < len(args) {
		mountVal = args[idx+1]
		consumed = 1
	} else if after, found := strings.CutPrefix(args[idx], "--mount="); found {
		mountVal = after
	} else {
		return "", 0, false
	}

	for _, part := range strings.Split(mountVal, ",") {
		k, v, hasEq := strings.Cut(strings.TrimSpace(part), "=")
		if !hasEq {
			continue
		}
		if k == "source" || k == "src" {
			return strings.TrimSpace(v), consumed, true
		}
	}
	return "", consumed, false
}

func isSensitiveHostMount(raw string) bool {
	p := strings.ToLower(strings.TrimSpace(raw))
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimRight(p, "/")
	if p == "" {
		return false
	}
	// Normalize ~/... and $HOME/... so suffix checks match uniformly.
	for _, prefix := range []string{"~/", "$home/", "${home}/"} {
		if after, ok := strings.CutPrefix(p, prefix); ok {
			p = "/" + after
			break
		}
	}
	for _, suffix := range sensitiveMountSuffixes {
		if p == suffix || strings.HasSuffix(p, suffix) || strings.Contains(p, suffix+"/") {
			return true
		}
	}
	return false
}

func checkContainerIsolationFlag(args []string, idx int) (desc string, consumed int, ok bool) {
	flag, val, consumed, hasVal := readFlagValue(args, idx)
	if !hasVal {
		return "", 0, false
	}
	lowerFlag := strings.ToLower(flag)
	lowerVal := strings.ToLower(strings.TrimSpace(val))

	switch lowerFlag {
	case "--network", "--net", "--pid", "--ipc", "--uts":
		if lowerVal == "host" {
			return flag + "=" + val, consumed, true
		}
	case "--cap-add":
		capName := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(val)), "CAP_")
		if dangerousCaps[capName] {
			return flag + "=" + val, consumed, true
		}
	case "--security-opt":
		if lowerVal == "seccomp=unconfined" || lowerVal == "seccomp:unconfined" ||
			lowerVal == "apparmor=unconfined" || lowerVal == "apparmor:unconfined" {
			return flag + "=" + val, consumed, true
		}
	case "-u", "--user":
		if isRootUserSpec(lowerVal) {
			return flag + "=" + val, consumed, true
		}
	}
	return "", 0, false
}

func readFlagValue(args []string, idx int) (flag, val string, consumed int, ok bool) {
	arg := args[idx]
	if !strings.HasPrefix(arg, "-") {
		return "", "", 0, false
	}
	if f, v, hasEq := strings.Cut(arg, "="); hasEq {
		return f, v, 0, true
	}
	if idx+1 < len(args) {
		return arg, args[idx+1], 1, true
	}
	return "", "", 0, false
}

func isRootUserSpec(val string) bool {
	user, _, _ := strings.Cut(val, ":")
	return user == "root" || user == "0"
}
