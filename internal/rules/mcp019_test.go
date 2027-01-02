package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP019(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name:     "lowercase sse transport flagged as info",
			server:   parser.Server{Name: "legacy", Type: "sse", URL: "https://api.example.com/sse", Line: 4},
			wantHits: 1,
		},
		{
			name:     "uppercase SSE transport flagged as info",
			server:   parser.Server{Name: "legacy-upper", Type: "SSE", URL: "https://api.example.com/sse"},
			wantHits: 1,
		},
		{
			name:     "streamable http transport allowed",
			server:   parser.Server{Name: "modern", Type: "http", URL: "https://api.example.com/mcp"},
			wantHits: 0,
		},
		{
			name:     "stdio transport allowed",
			server:   parser.Server{Name: "local", Type: "stdio", Command: "npx"},
			wantHits: 0,
		},
		{
			name:     "omitted type allowed",
			server:   parser.Server{Name: "default", URL: "https://api.example.com/sse"},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP019{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			if tc.wantHits == 1 {
				if got[0].RuleID != "MCP019" || got[0].Severity != SeverityInfo {
					t.Errorf("unexpected finding metadata: %+v", got[0])
				}
			}
		})
	}
}
