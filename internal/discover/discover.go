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
		// Deduplicate by canonical path so the same file reached via a
		// relative path, an absolute path, or a symlink is linted once.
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

		root := filepath.Clean(target)
		// WalkDir does not descend into a symlinked root directory, so
		// resolve an explicitly requested symlink first. Discovered paths
		// are mapped back under the requested root for display.
		walkRoot := root
		if resolved, err := filepath.EvalSymlinks(root); err == nil {
			walkRoot = resolved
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
				if walkRoot != root {
					if rel, err := filepath.Rel(walkRoot, path); err == nil {
						path = filepath.Join(root, rel)
					}
				}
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

// canonicalPath returns an absolute, symlink-resolved form of path for
// deduplication, falling back to the absolute (or original) path when
// resolution is not possible.
func canonicalPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return path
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
	case ".mcp.json", "mcp.json", "claude_desktop_config.json":
		return true
	default:
		return strings.HasSuffix(base, ".mcp.json")
	}
}
