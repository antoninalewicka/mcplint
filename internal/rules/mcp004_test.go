package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP004(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name:     "remote http URL flagged",
			server:   parser.Server{Name: "api", URL: "http://mcp.example.com/sse", Line: 4},
			wantHits: 1,
		},
		{
			name:     "remote http IP flagged",
			server:   parser.Server{Name: "internal", URL: "http://10.0.0.5:8080/mcp"},
			wantHits: 1,
		},
		{
			name:     "remote https URL allowed",
			server:   parser.Server{Name: "api", URL: "https://mcp.example.com/mcp"},
			wantHits: 0,
		},
		{
			name:     "localhost http allowed",
			server:   parser.Server{Name: "dev", URL: "http://localhost:3000/mcp"},
			wantHits: 0,
		},
		{
			name:     "subdomain localhost http allowed",
			server:   parser.Server{Name: "dev", URL: "http://api.localhost:3000/mcp"},
			wantHits: 0,
		},
		{
			name:     "127.0.0.1 http allowed",
			server:   parser.Server{Name: "dev", URL: "http://127.0.0.1:8080/mcp"},
			wantHits: 0,
		},
		{
			name:     "IPv6 loopback http allowed",
			server:   parser.Server{Name: "dev", URL: "http://[::1]:8080/mcp"},
			wantHits: 0,
		},
		{
			name:     "stdio server without URL ignored",
			server:   parser.Server{Name: "local", Command: "node", Args: []string{"index.js"}},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP004{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			if tc.wantHits == 1 {
				if got[0].RuleID != "MCP004" || got[0].Severity != SeverityError {
					t.Errorf("unexpected finding metadata: %+v", got[0])
				}
			}
		})
	}
}
