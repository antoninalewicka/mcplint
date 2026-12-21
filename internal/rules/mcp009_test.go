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
