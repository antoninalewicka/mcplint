package rules

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP002 detects container images using :latest or missing an explicit tag/digest.
type MCP002 struct{}

// ID returns the rule identifier.
func (MCP002) ID() string { return "MCP002" }

// Description returns a short summary of the rule.
func (MCP002) Description() string {
	return "Container image must specify an explicit non-latest tag or sha256 digest"
}

// DefaultSeverity returns the default severity for MCP002.
func (MCP002) DefaultSeverity() Severity { return SeverityError }

// Check inspects servers running docker or podman containers for unpinned images.
func (MCP002) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		unwrappedCmd, unwrappedArgs := unwrapCommand(srv.Command, srv.Args)
		cmd := normalizeContainerCLI(unwrappedCmd)
		if cmd == "" {
			continue
		}
		img := extractDockerRunImage(unwrappedArgs)
		if img == "" || isPinnedImage(img) {
			continue
		}
		findings = append(findings, Finding{
			Message: fmt.Sprintf("server %q runs unpinned container image %q via %s", srv.Name, img, cmd),
			Hint:    "Pin the image to a version tag or @sha256:... digest instead of :latest or an untagged image",
			Server:  srv.Name,
			Line:    srv.Line,
		})
	}
	return findings
}

func normalizeContainerCLI(command string) string {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	base = strings.TrimSuffix(base, ".exe")
	switch base {
	case "docker", "podman":
		return base
	default:
		return ""
	}
}

var dockerRunValueFlags = map[string]bool{
	"-e": true, "--env": true, "--env-file": true,
	"-v": true, "--volume": true, "--mount": true,
	"-p": true, "--publish": true,
	"-u": true, "--user": true,
	"-w": true, "--workdir": true,
	"-l": true, "--label": true,
	"-h": true, "--hostname": true,
	"-m": true, "--memory": true, "--cpus": true,
	"--name": true, "--network": true, "--net": true,
	"--entrypoint": true, "--platform": true, "--pull": true,
	"--restart": true, "--add-host": true, "--device": true,
	"--cap-add": true, "--cap-drop": true, "--security-opt": true,
}

var dockerGlobalValueFlags = map[string]bool{
	"-H": true, "--host": true,
	"-c": true, "--context": true, "--connection": true,
	"--config": true, "-l": true, "--log-level": true,
	"--tlscacert": true, "--tlscert": true, "--tlskey": true,
	"--identity": true, "--url": true,
}

func extractDockerRunImage(args []string) string {
	runIdx := -1
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if dockerGlobalValueFlags[arg] {
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if arg == "run" {
			runIdx = i
		}
		break
	}
	if runIdx == -1 {
		return ""
	}

	for i := runIdx + 1; i < len(args); i++ {
		arg := args[i]
		if arg == "--" && i+1 < len(args) {
			return args[i+1]
		}
		if dockerRunValueFlags[arg] {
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

func isPinnedImage(img string) bool {
	if _, digest, ok := strings.Cut(img, "@sha256:"); ok {
		return len(digest) > 0
	}

	lastPart := img
	if slash := strings.LastIndex(img, "/"); slash != -1 {
		lastPart = img[slash+1:]
	}
	_, tag, hasTag := strings.Cut(lastPart, ":")
	if !hasTag || tag == "" {
		return false
	}
	return !strings.EqualFold(tag, "latest")
}
