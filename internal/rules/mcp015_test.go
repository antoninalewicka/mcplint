package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP015(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name: "flag --host 0.0.0.0 flagged",
			server: parser.Server{
				Name:    "srv",
				Command: "uvx",
				Args:    []string{"mcp-server==1.0.0", "--host", "0.0.0.0", "--port", "8080"},
				Line:    4,
			},
			wantHits: 1,
		},
		{
			name: "flag --bind=0.0.0.0:8080 flagged",
			server: parser.Server{
				Name:    "srv",
				Command: "mcp-server",
				Args:    []string{"--bind=0.0.0.0:8080"},
			},
			wantHits: 1,
		},
		{
			name: "flag --listen :8080 flagged",
			server: parser.Server{
				Name:    "srv",
				Command: "mcp-server",
				Args:    []string{"--listen", ":8080"},
			},
			wantHits: 1,
		},
		{
			name: "IPv6 wildcard --host :: flagged",
			server: parser.Server{
				Name:    "srv",
				Command: "mcp-server",
				Args:    []string{"--host", "::"},
			},
			wantHits: 1,
		},
		{
			name: "docker publish 0.0.0.0:8080:8080 flagged",
			server: parser.Server{
				Name:    "container",
				Command: "docker",
				Args:    []string{"run", "-i", "--rm", "-p", "0.0.0.0:8080:8080", "ghcr.io/org/mcp:1.0.0"},
			},
			wantHits: 1,
		},
		{
			name: "env HOST=0.0.0.0 flagged",
			server: parser.Server{
				Name:    "env-srv",
				Command: "node",
				Args:    []string{"server.js"},
				Env:     map[string]string{"HOST": "0.0.0.0"},
			},
			wantHits: 1,
		},
		{
			name: "loopback --host 127.0.0.1 allowed",
			server: parser.Server{
				Name:    "safe",
				Command: "mcp-server",
				Args:    []string{"--host", "127.0.0.1", "--port", "8080"},
			},
			wantHits: 0,
		},
		{
			name: "docker publish 127.0.0.1:8080:8080 allowed",
			server: parser.Server{
				Name:    "safe-docker",
				Command: "docker",
				Args:    []string{"run", "-i", "--rm", "-p", "127.0.0.1:8080:8080", "ghcr.io/org/mcp:1.0.0"},
			},
			wantHits: 0,
		},
		{
			name: "client URL with 0.0.0.0 ignored",
			server: parser.Server{
				Name:    "client",
				Command: "mcp-client",
				Args:    []string{"http://0.0.0.0:8080/mcp"},
			},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP015{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			for _, f := range got {
				if f.RuleID != "MCP015" || f.Severity != SeverityWarning {
					t.Errorf("unexpected finding metadata: %+v", f)
				}
			}
		})
	}
}
