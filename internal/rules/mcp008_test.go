package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP008(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name:     "remote https without headers warns",
			server:   parser.Server{Name: "api", URL: "https://mcp.example.com/sse", Line: 4},
			wantHits: 1,
		},
		{
			name: "remote https with only non-auth header warns",
			server: parser.Server{
				Name:    "api",
				URL:     "https://mcp.example.com/sse",
				Headers: map[string]string{"User-Agent": "mcplint"},
			},
			wantHits: 1,
		},
		{
			name: "remote https with Authorization header allowed",
			server: parser.Server{
				Name:    "api",
				URL:     "https://mcp.example.com/sse",
				Headers: map[string]string{"Authorization": "Bearer ${API_TOKEN}"},
			},
			wantHits: 0,
		},
		{
			name: "remote https with X-API-Key header allowed",
			server: parser.Server{
				Name:    "api",
				URL:     "https://mcp.example.com/sse",
				Headers: map[string]string{"X-API-Key": "${API_KEY}"},
			},
			wantHits: 0,
		},
		{
			name:     "localhost https without headers allowed",
			server:   parser.Server{Name: "dev", URL: "https://localhost:8443/mcp"},
			wantHits: 0,
		},
		{
			name:     "remote http handled by MCP004 not MCP008",
			server:   parser.Server{Name: "plain", URL: "http://mcp.example.com/sse"},
			wantHits: 0,
		},
		{
			name:     "stdio server ignored",
			server:   parser.Server{Name: "local", Command: "node", Args: []string{"server.js"}},
			wantHits: 0,
		},
		{
			name:     "known OAuth 2.1 host skipped by default",
			server:   parser.Server{Name: "copilot", URL: "https://api.githubcopilot.com/mcp/"},
			wantHits: 0,
		},
		{
			name:     "known OAuth 2.1 host check is case-insensitive",
			server:   parser.Server{Name: "supabase", URL: "https://MCP.SUPABASE.COM/mcp"},
			wantHits: 0,
		},
		{
			name:     "known public docs host skipped by default",
			server:   parser.Server{Name: "docs", URL: "https://learn.microsoft.com/api/mcp"},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP008{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			if tc.wantHits == 1 {
				if got[0].RuleID != "MCP008" || got[0].Severity != SeverityInfo {
					t.Errorf("unexpected finding metadata: %+v", got[0])
				}
			}
		})
	}
}
