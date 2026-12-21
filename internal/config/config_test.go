package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParse(t *testing.T) {
	raw := `
ignore:
  - MCP008
allowed_hosts:
  - internal.corp.local
  - "*.company.internal"
servers:
  dev-api:
    ignore:
      - MCP004
files:
  "examples/*.json":
    ignore:
      - MCP001
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(cfg.Ignore) != 1 || cfg.Ignore[0] != "MCP008" {
		t.Errorf("unexpected ignore: %v", cfg.Ignore)
	}
	if len(cfg.AllowedHosts) != 2 {
		t.Errorf("unexpected allowed_hosts: %v", cfg.AllowedHosts)
	}
	if len(cfg.Servers["dev-api"].Ignore) != 1 {
		t.Errorf("unexpected servers: %v", cfg.Servers)
	}
	if len(cfg.Files["examples/*.json"].Ignore) != 1 {
		t.Errorf("unexpected files: %v", cfg.Files)
	}
}

func TestParseEmptyAndUnknownField(t *testing.T) {
	cfg, err := Parse([]byte("# only comments\n"))
	if err != nil {
		t.Fatalf("empty YAML should succeed, got: %v", err)
	}
	if len(cfg.Ignore) != 0 || len(cfg.AllowedHosts) != 0 {
		t.Errorf("expected empty config, got: %+v", cfg)
	}

	if _, err := Parse([]byte("unknown_key: true\n")); err == nil {
		t.Fatal("expected error for unknown YAML field")
	}
}

func TestLoadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".mcplint.yaml")
	if err := os.WriteFile(path, []byte("ignore:\n  - MCP009\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile failed: %v", err)
	}
	if len(cfg.Ignore) != 1 || cfg.Ignore[0] != "MCP009" {
		t.Errorf("unexpected ignore from file: %v", cfg.Ignore)
	}
}
