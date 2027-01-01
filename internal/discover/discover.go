// Package discover finds MCP configuration files in files and directories.
package discover

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var skippedDirs = map[string]struct{}{
	".git":         {},
	"node_modules": {},
	"vendor":       {},
	".venv":        {},
	"venv":         {},
	"dist":         {},
	"build":        {},
	"target":       {},
	".next":        {},
	".cache":       {},
}

// Find resolves explicit file paths and walks directories for MCP configuration files.
// When targets is empty, it defaults to scanning the current directory.
func Find(targets []string) ([]string, error) {
	if len(targets) == 0 {
		targets = []string{"."}
	}

	seen := make(map[string]struct{})
	var files []string
	add := func(path string) {
		clean := filepath.Clean(path)
		key := canonicalPath(clean)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		files = append(files, clean)
	}

	for _, target := range targets {
		info, err := os.Stat(target)
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", target, err)
		}
		if !info.IsDir() {
			add(target)
			continue
		}

		walkRoot := filepath.Clean(target)
		if linfo, lerr := os.Lstat(target); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
			if resolved, rerr := filepath.EvalSymlinks(target); rerr == nil {
				walkRoot = resolved
			}
		}

		err = filepath.WalkDir(walkRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if path != walkRoot {
					if _, skip := skippedDirs[d.Name()]; skip {
						return filepath.SkipDir
					}
				}
				return nil
			}
			if IsMCPConfig(path) {
				add(path)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk %s: %w", target, err)
		}
	}

	slices.Sort(files)
	return files, nil
}

func canonicalPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	return abs
}

// IsMCPConfig reports whether path matches a known MCP client configuration filename.
func IsMCPConfig(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	switch base {
	case ".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json":
		return true
	default:
		return strings.HasSuffix(base, ".mcp.json")
	}
}
