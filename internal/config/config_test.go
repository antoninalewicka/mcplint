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

func TestIsIgnored(t *testing.T) {
	cfg := &Config{
		Ignore: []string{"MCP008"},
		Servers: map[string]RuleOverride{
			"dev-api": {Ignore: []string{"mcp004"}},
		},
		Files: map[string]RuleOverride{
			"examples/*.json": {Ignore: []string{"MCP001"}},
			"*.local.json":    {Ignore: []string{"MCP003"}},
		},
	}

	if !cfg.IsIgnored("MCP008", ".mcp.json", "any") {
		t.Error("expected global ignore for MCP008")
	}
	if !cfg.IsIgnored("MCP004", ".mcp.json", "dev-api") {
		t.Error("expected case-insensitive server ignore for MCP004 on dev-api")
	}
	if cfg.IsIgnored("MCP004", ".mcp.json", "prod-api") {
		t.Error("did not expect MCP004 ignored on prod-api")
	}
	if !cfg.IsIgnored("MCP001", "examples/insecure.json", "any") {
		t.Error("expected file glob ignore for MCP001")
	}
	if !cfg.IsIgnored("MCP003", "dir/dev.local.json", "any") {
		t.Error("expected basename glob ignore for MCP003")
	}
	if cfg.IsIgnored("MCP002", ".mcp.json", "dev-api") {
		t.Error("did not expect MCP002 to be ignored")
	}

	var nilCfg *Config
	if nilCfg.IsIgnored("MCP001", ".mcp.json", "srv") {
		t.Error("nil config should not ignore rules")
	}
}

func TestIsHostAllowed(t *testing.T) {
	cfg := &Config{
		AllowedHosts: []string{
			"internal.corp.local",
			"*.company.internal",
		},
	}

	if !cfg.IsHostAllowed("INTERNAL.CORP.LOCAL") {
		t.Error("expected exact host match (case-insensitive)")
	}
	if !cfg.IsHostAllowed("mcp.company.internal") {
		t.Error("expected wildcard host match")
	}
	if cfg.IsHostAllowed("company.internal") {
		t.Error("wildcard *.company.internal should not match apex domain")
	}
	if cfg.IsHostAllowed("evil.com") {
		t.Error("unexpected allowed host")
	}

	var nilCfg *Config
	if nilCfg.IsHostAllowed("internal.corp.local") {
		t.Error("nil config should not allow hosts")
	}
}
