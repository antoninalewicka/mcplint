package rules

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP001 detects unpinned package runners (npx, uvx, bunx, pnpm dlx, yarn dlx, pipx run, go run, deno run).
type MCP001 struct{}

// ID returns the rule identifier.
func (MCP001) ID() string { return "MCP001" }

// Description returns a short summary of the rule.
func (MCP001) Description() string {
	return "Package runner must pin an exact package version"
}

// DefaultSeverity returns the default severity for MCP001.
func (MCP001) DefaultSeverity() Severity { return SeverityError }

var (
	goRunValueFlags = map[string]bool{
		"-C": true, "-mod": true, "-tags": true, "-exec": true,
		"-ldflags": true, "-gcflags": true, "-overlay": true,
		"-pkgdir": true, "-toolexec": true,
	}
	denoRunValueFlags = map[string]bool{
		"-c": true, "--config": true, "--import-map": true,
		"--env-file": true, "--lock": true, "--cert": true,
	}
	dnxValueFlags = map[string]bool{
		"--source": true, "--add-source": true,
		"--configfile": true, "--framework": true,
	}
	urlVersionRe = regexp.MustCompile(`@v?\d+\.\d+(?:\.\d+)?(?:[/-]|$)`)
)

// Check inspects servers for unpinned package runner executions.
func (MCP001) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		runner, rest := resolveRunner(srv.Command, srv.Args)
		if runner == "" {
			continue
		}
		pkg := extractRunnerPackage(runner, rest)
		if pkg == "" || isLocalTarget(runner, pkg) || isPinnedPackage(runner, pkg) {
			continue
		}
		findings = append(findings, Finding{
			Message: fmt.Sprintf("server %q runs unpinned package %q via %s", srv.Name, pkg, runner),
			Hint:    "Pin an exact version (e.g. pkg@1.2.3, pkg==1.2.3, or module@v1.2.3) to prevent supply-chain drift",
			Server:  srv.Name,
			Line:    srv.Line,
		})
	}
	return findings
}

func resolveRunner(command string, args []string) (string, []string) {
	command, args = unwrapCommand(command, args)
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	base = strings.TrimSuffix(base, ".exe")
	base = strings.TrimSuffix(base, ".cmd")
	switch base {
	case "npx", "uvx", "bunx", "pnpx", "dnx":
		return base, args
	case "pnpm", "yarn":
		if len(args) > 0 && args[0] == "dlx" {
			return base + " dlx", args[1:]
		}
	case "npm":
		if len(args) > 0 && args[0] == "exec" {
			return "npm exec", args[1:]
		}
	case "bun":
		if len(args) > 0 && args[0] == "x" {
			return "bun x", args[1:]
		}
	case "uv":
		if len(args) >= 2 && args[0] == "tool" && args[1] == "run" {
			return "uv tool run", args[2:]
		}
	case "dotnet":
		if len(args) > 0 && args[0] == "dnx" {
			return "dotnet dnx", args[1:]
		}
	case "pipx", "go", "deno":
		if len(args) > 0 && args[0] == "run" {
			return base + " run", args[1:]
		}
	}
	return "", nil
}

func extractRunnerPackage(runner string, args []string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" && i+1 < len(args) {
			return args[i+1]
		}
		if runner == "uvx" || runner == "uv tool run" {
			if after, ok := strings.CutPrefix(arg, "--from="); ok {
				return after
			}
			if arg == "--from" && i+1 < len(args) {
				return args[i+1]
			}
		}
		if runner == "pipx run" {
			if after, ok := strings.CutPrefix(arg, "--spec="); ok {
				return after
			}
			if arg == "--spec" && i+1 < len(args) {
				return args[i+1]
			}
		}
		if runner == "npx" || runner == "npm exec" || runner == "pnpx" || runner == "pnpm dlx" || runner == "yarn dlx" {
			if after, ok := strings.CutPrefix(arg, "--package="); ok {
				return after
			}
			if after, ok := strings.CutPrefix(arg, "-p="); ok {
				return after
			}
			if (arg == "-p" || arg == "--package") && i+1 < len(args) {
				return args[i+1]
			}
		}
		if runner == "go run" && goRunValueFlags[arg] && i+1 < len(args) {
			i++
			continue
		}
		if runner == "deno run" && denoRunValueFlags[arg] && i+1 < len(args) {
			i++
			continue
		}
		if (runner == "dnx" || runner == "dotnet dnx") && dnxValueFlags[arg] && i+1 < len(args) {
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		return arg
	}
	return ""
}

func isLocalTarget(runner, pkg string) bool {
	if strings.HasPrefix(pkg, "./") || strings.HasPrefix(pkg, "../") || strings.HasPrefix(pkg, "/") {
		return true
	}
	switch runner {
	case "go run":
		return pkg == "." || strings.HasSuffix(pkg, ".go")
	case "deno run":
		lower := strings.ToLower(pkg)
		return !strings.HasPrefix(lower, "http://") &&
			!strings.HasPrefix(lower, "https://") &&
			!strings.HasPrefix(lower, "npm:") &&
			!strings.HasPrefix(lower, "jsr:")
	default:
		return false
	}
}

func isPinnedPackage(runner, pkg string) bool {
	switch runner {
	case "uvx", "uv tool run", "pipx run":
		if _, ver, ok := strings.Cut(pkg, "=="); ok {
			return isExactVersion(ver)
		}
	case "go run":
		atIdx := strings.LastIndex(pkg, "@")
		if atIdx <= 0 {
			return false
		}
		return isExactVersion(strings.TrimPrefix(pkg[atIdx+1:], "v"))
	case "deno run":
		lower := strings.ToLower(pkg)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			return urlVersionRe.MatchString(pkg)
		}
		if after, ok := strings.CutPrefix(pkg, "npm:"); ok {
			pkg = after
		} else if after, ok := strings.CutPrefix(pkg, "jsr:"); ok {
			pkg = after
		}
	}

	atIdx := strings.LastIndex(pkg, "@")
	if atIdx <= 0 {
		return false
	}
	if strings.HasPrefix(pkg, "@") && !strings.Contains(pkg[:atIdx], "/") {
		return false
	}
	return isExactVersion(pkg[atIdx+1:])
}

func isExactVersion(ver string) bool {
	if len(ver) == 0 || ver[0] < '0' || ver[0] > '9' {
		return false
	}
	return !strings.ContainsAny(ver, "*xX")
}
