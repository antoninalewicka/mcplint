package rules

import (
	"path/filepath"
	"strings"
)

const maxUnwrapDepth = 4

var envValueFlags = map[string]bool{
	"-u": true, "--unset": true,
	"-C": true, "--chdir": true,
}

var sudoValueFlags = map[string]bool{
	"-u": true, "--user": true,
	"-g": true, "--group": true,
	"-h": true, "--host": true,
	"-p": true, "--prompt": true,
	"-r": true, "--role": true,
	"-t": true, "--type": true,
	"-C": true, "--close-from": true,
	"-D": true, "--chdir": true,
	"-R": true, "--chroot": true,
	"-T": true, "--command-timeout": true,
	"-U": true, "--other-user": true,
}

// unwrapCommand strips leading `env` and `sudo` command wrappers (along with their
// flags and KEY=VALUE assignments) so downstream rules inspect the actual executable.
func unwrapCommand(command string, args []string) (string, []string) {
	cmd, rest := command, args
	for range maxUnwrapDepth {
		base := strings.ToLower(filepath.Base(strings.TrimSpace(cmd)))
		base = strings.TrimSuffix(base, ".exe")

		var valueFlags map[string]bool
		switch base {
		case "env":
			valueFlags = envValueFlags
		case "sudo":
			valueFlags = sudoValueFlags
		default:
			return cmd, rest
		}

		nextCmd, nextArgs, ok := stripWrapperArgs(rest, valueFlags)
		if !ok {
			return cmd, rest
		}
		cmd, rest = nextCmd, nextArgs
	}
	return cmd, rest
}

func stripWrapperArgs(args []string, valueFlags map[string]bool) (string, []string, bool) {
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if arg == "--" {
			if i+1 < len(args) && strings.TrimSpace(args[i+1]) != "" {
				return args[i+1], args[i+2:], true
			}
			return "", nil, false
		}
		if strings.HasPrefix(arg, "-") {
			if !strings.Contains(arg, "=") && valueFlags[arg] {
				i++
			}
			continue
		}
		if isEnvAssignment(arg) {
			continue
		}
		return arg, args[i+1:], true
	}
	return "", nil, false
}

func isEnvAssignment(s string) bool {
	name, _, ok := strings.Cut(s, "=")
	if !ok || name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}
