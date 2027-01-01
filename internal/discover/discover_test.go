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
		touch(t, dir, "mcp_config.json"),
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

func TestFindSymlinkedDirAndDedupe(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	cfgFile := touch(t, realDir, ".mcp.json")

	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}

	got, err := Find([]string{linkDir})
	if err != nil {
		t.Fatalf("Find(linkDir) failed: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("Find(linkDir) = %v, want 1 file", got)
	}

	// Passing both the real path and the symlink must deduplicate to one result.
	gotBoth, err := Find([]string{realDir, linkDir, cfgFile})
	if err != nil {
		t.Fatalf("Find(realDir, linkDir, cfgFile) failed: %v", err)
	}
	if len(gotBoth) != 1 {
		t.Fatalf("Find(realDir, linkDir, cfgFile) = %v, want 1 deduplicated file", gotBoth)
	}
}
