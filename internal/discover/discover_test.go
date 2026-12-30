package discover

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func touch(t *testing.T, root, rel string) string {
	t.Helper()
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
	return full
}

func TestFind(t *testing.T) {
	dir := t.TempDir()
	want := []string{
		touch(t, dir, ".mcp.json"),
		touch(t, dir, ".vscode/mcp.json"),
		touch(t, dir, ".cursor/mcp.json"),
		touch(t, dir, "claude_desktop_config.json"),
		touch(t, dir, "examples/insecure.mcp.json"),
	}
	// Non-MCP files and skipped directories should be ignored.
	touch(t, dir, "package.json")
	touch(t, dir, "node_modules/pkg/.mcp.json")
	touch(t, dir, ".git/mcp.json")
	touch(t, dir, "vendor/mcp.json")

	slices.Sort(want)

	got, err := Find([]string{dir, want[0]})
	if err != nil {
		t.Fatalf("Find failed: %v", err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("Find() = %v, want %v", got, want)
	}
}

func TestFindExplicitNonStandardFile(t *testing.T) {
	dir := t.TempDir()
	custom := touch(t, dir, "custom-config.json")

	got, err := Find([]string{custom})
	if err != nil {
		t.Fatalf("Find failed: %v", err)
	}
	if len(got) != 1 || got[0] != custom {
		t.Errorf("Find() = %v, want [%s]", got, custom)
	}
}

func TestFindMissingTarget(t *testing.T) {
	if _, err := Find([]string{"/nonexistent/mcplint-target"}); err == nil {
		t.Fatal("expected error for missing target, got nil")
	}
}

func TestFindSymlinkedDirectory(t *testing.T) {
	dir := t.TempDir()
	touch(t, dir, ".mcp.json")
	touch(t, dir, ".vscode/mcp.json")

	link := filepath.Join(t.TempDir(), "linked-configs")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	got, err := Find([]string{link})
	if err != nil {
		t.Fatalf("Find failed: %v", err)
	}
	want := []string{
		filepath.Join(link, ".mcp.json"),
		filepath.Join(link, ".vscode", "mcp.json"),
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("Find() = %v, want %v", got, want)
	}
}

func TestFindDeduplicatesSameFileViaDifferentPaths(t *testing.T) {
	dir := t.TempDir()
	file := touch(t, dir, ".mcp.json")
	t.Chdir(dir)

	got, err := Find([]string{dir, ".mcp.json", file})
	if err != nil {
		t.Fatalf("Find failed: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("Find() = %v, want exactly one entry for %s", got, file)
	}
}
