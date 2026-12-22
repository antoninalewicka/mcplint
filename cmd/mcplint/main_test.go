package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/antoninalewicka/mcplint/internal/rules"
)

func writeTempFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func TestRunVersionAndErrors(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--version"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("--version exit = %d, want %d", code, exitOK)
	}
	if !strings.HasPrefix(stdout.String(), "mcplint ") {
		t.Errorf("unexpected version output: %q", stdout.String())
	}

	cases := [][]string{
		{"--unknown-flag"},
		{"--format", "xml", "a.json"},
		{"--fail-on", "critical", "a.json"},
		{"--config", "/nonexistent/.mcplint.yaml", "a.json"},
		{"/nonexistent/mcp.json"},
	}
	for _, args := range cases {
		stdout.Reset()
		stderr.Reset()
		if code := run(args, &stdout, &stderr); code != exitError {
			t.Errorf("run(%v) exit = %d, want %d (stderr=%q)", args, code, exitError, stderr.String())
		}
	}
}

func TestRunCleanAndFindings(t *testing.T) {
	dir := t.TempDir()
	clean := writeTempFile(t, dir, "clean.mcp.json", `{
		"mcpServers": {
			"fs": {
				"command": "npx",
				"args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "./workspace"]
			}
		}
	}`)
	insecure := writeTempFile(t, dir, "insecure.mcp.json", `{
		"mcpServers": {
			"remote": {
				"url": "https://mcp.example.com/sse"
			},
			"fs": {
				"command": "npx",
				"args": ["-y", "@modelcontextprotocol/server-filesystem"]
			}
		}
	}`)

	var stdout, stderr bytes.Buffer
	if code := run([]string{clean}, &stdout, &stderr); code != exitOK {
		t.Fatalf("clean exit = %d, want 0 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("expected silent output for clean config, got %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--format", "json", insecure}, &stdout, &stderr); code != exitFindings {
		t.Fatalf("insecure exit = %d, want 1", code)
	}
	var findings []rules.Finding
	if err := json.Unmarshal(stdout.Bytes(), &findings); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}

	stdout.Reset()
	if code := run([]string{"--format", "sarif", "--fail-on", "never", insecure}, &stdout, &stderr); code != exitOK {
		t.Fatalf("--fail-on=never exit = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), `"version": "2.1.0"`) {
		t.Errorf("expected SARIF 2.1.0 output, got %q", stdout.String())
	}
}

func TestRunConfigAndFailOnWarning(t *testing.T) {
	dir := t.TempDir()
	mcpFile := writeTempFile(t, dir, ".mcp.json", `{
		"mcpServers": {
			"remote": {
				"url": "https://mcp.example.com/sse"
			}
		}
	}`)
	cfgFile := writeTempFile(t, dir, ".mcplint.yaml", "allowed_hosts:\n  - mcp.example.com\n")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--fail-on", "error", mcpFile}, &stdout, &stderr); code != exitOK {
		t.Fatalf("warning with --fail-on=error exit = %d, want 0", code)
	}

	stdout.Reset()
	if code := run([]string{"--fail-on", "warning", mcpFile}, &stdout, &stderr); code != exitFindings {
		t.Fatalf("warning with --fail-on=warning exit = %d, want 1", code)
	}

	stdout.Reset()
	if code := run([]string{"--config", cfgFile, "--fail-on", "warning", mcpFile}, &stdout, &stderr); code != exitOK {
		t.Fatalf("allowed host exit = %d, want 0 (stdout=%q)", code, stdout.String())
	}
}

func TestRunDirectoryDiscovery(t *testing.T) {
	dir := t.TempDir()
	vscodeDir := filepath.Join(dir, ".vscode")
	if err := os.MkdirAll(vscodeDir, 0o755); err != nil {
		t.Fatalf("mkdir .vscode: %v", err)
	}
	writeTempFile(t, vscodeDir, "mcp.json", `{
		"servers": {
			"fs": {
				"command": "npx",
				"args": ["-y", "@modelcontextprotocol/server-filesystem"]
			}
		}
	}`)

	var stdout, stderr bytes.Buffer
	if code := run([]string{dir}, &stdout, &stderr); code != exitFindings {
		t.Fatalf("directory scan exit = %d, want 1 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "MCP001") {
		t.Errorf("expected MCP001 in output, got %q", stdout.String())
	}
}
