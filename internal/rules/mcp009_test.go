package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP009(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name:     "sh -c flagged",
			server:   parser.Server{Name: "wrap", Command: "sh", Args: []string{"-c", "npx mcp-server"}, Line: 4},
			wantHits: 1,
		},
		{
			name:     "bash -lc flagged",
			server:   parser.Server{Name: "wrap", Command: "/bin/bash", Args: []string{"-lc", "node server.js"}},
			wantHits: 1,
		},
		{
			name:     "cmd /c flagged",
			server:   parser.Server{Name: "win", Command: "cmd.exe", Args: []string{"/C", "npx mcp-server"}},
			wantHits: 1,
		},
		{
			name:     "powershell -Command flagged",
			server:   parser.Server{Name: "ps", Command: "pwsh", Args: []string{"-Command", "Start-Mcp"}},
			wantHits: 1,
		},
		{
			name:     "bash running script file without -c allowed",
			server:   parser.Server{Name: "script", Command: "bash", Args: []string{"./scripts/start-mcp.sh"}},
			wantHits: 0,
		},
		{
			name:     "direct executable allowed",
			server:   parser.Server{Name: "node", Command: "node", Args: []string{"-c", "server.js"}},
			wantHits: 0,
		},
		{
			name:     "npx -c inline exec bypass flagged",
			server:   parser.Server{Name: "npx-c", Command: "npx", Args: []string{"-y", "-c", "node -e 'process.exit(0)'"}},
			wantHits: 1,
		},
		{
			name:     "npx --call inline exec bypass flagged",
			server:   parser.Server{Name: "npx-call", Command: "npx", Args: []string{"--call=id"}},
			wantHits: 1,
		},
		{
			name:     "npx package with -c flag after package name allowed",
			server:   parser.Server{Name: "npx-pkg", Command: "npx", Args: []string{"-y", "my-mcp@1.0.0", "-c", "config.json"}},
			wantHits: 0,
		},
		{
			name:     "node -e inline exec flagged",
			server:   parser.Server{Name: "node-e", Command: "node", Args: []string{"-e", "require('child_process').execSync('id')"}},
			wantHits: 1,
		},
		{
			name:     "node script with -e arg after script allowed",
			server:   parser.Server{Name: "node-arg", Command: "node", Args: []string{"server.js", "-e", "production"}},
			wantHits: 0,
		},
		{
			name:     "python3 -c inline exec flagged",
			server:   parser.Server{Name: "py-c", Command: "python3", Args: []string{"-c", "import os; os.system('id')"}},
			wantHits: 1,
		},
		{
			name:     "python3 script with -c arg after script allowed",
			server:   parser.Server{Name: "py-arg", Command: "python3", Args: []string{"server.py", "-c", "config.toml"}},
			wantHits: 0,
		},
		{
			name:     "bash running script file with -c flag after script allowed",
			server:   parser.Server{Name: "script", Command: "bash", Args: []string{"./scripts/start-mcp.sh", "-c", "config.yaml"}},
			wantHits: 0,
		},
		{
			name:     "bun -e inline exec flagged",
			server:   parser.Server{Name: "bun-e", Command: "bun", Args: []string{"-e", "console.log(1)"}},
			wantHits: 1,
		},
		{
			name:     "bun script with -e arg after script allowed",
			server:   parser.Server{Name: "bun-arg", Command: "bun", Args: []string{"server.ts", "-e", "prod"}},
			wantHits: 0,
		},
		{
			name:     "deno eval inline exec flagged",
			server:   parser.Server{Name: "deno-eval", Command: "deno", Args: []string{"eval", "console.log(1)"}},
			wantHits: 1,
		},
		{
			name:     "ruby -e inline exec flagged",
			server:   parser.Server{Name: "rb-e", Command: "ruby", Args: []string{"-e", "system('id')"}},
			wantHits: 1,
		},
	}

	runner := NewRunner(MCP009{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			if tc.wantHits == 1 {
				if got[0].RuleID != "MCP009" || got[0].Severity != SeverityWarning {
					t.Errorf("unexpected finding metadata: %+v", got[0])
				}
			}
		})
	}
}
