package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP005(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name:     "AWS IMDS IPv4 in URL",
			server:   parser.Server{Name: "imds", URL: "http://169.254.169.254/latest/meta-data/", Line: 4},
			wantHits: 1,
		},
		{
			name:     "AWS IMDS IPv6 in URL",
			server:   parser.Server{Name: "imds6", URL: "http://[fd00:ec2::254]/latest/meta-data/"},
			wantHits: 1,
		},
		{
			name:     "GCP metadata host in URL",
			server:   parser.Server{Name: "gcp", URL: "https://metadata.google.internal/computeMetadata/v1/"},
			wantHits: 1,
		},
		{
			name:     "metadata endpoint in args",
			server:   parser.Server{Name: "fetch", Command: "curl", Args: []string{"http://169.254.169.254/latest/api/token"}},
			wantHits: 1,
		},
		{
			name:     "metadata endpoint in env",
			server:   parser.Server{Name: "proxy", Command: "node", Env: map[string]string{"TARGET_URL": "http://metadata.google.internal"}},
			wantHits: 1,
		},
		{
			name:     "metadata endpoint in headers",
			server:   parser.Server{Name: "hdr", URL: "https://api.example.com/mcp", Headers: map[string]string{"X-Forwarded-Host": "169.254.169.254"}},
			wantHits: 1,
		},
		{
			name:     "IPv6-mapped hex AWS IMDS in URL",
			server:   parser.Server{Name: "imds-hex", URL: "http://[::ffff:a9fe:a9fe]/latest/meta-data/"},
			wantHits: 1,
		},
		{
			name:     "EC2 instance-data alias in URL",
			server:   parser.Server{Name: "ec2", URL: "http://instance-data.ec2.internal/latest/meta-data/"},
			wantHits: 1,
		},
		{
			name:     "normal remote URL allowed",
			server:   parser.Server{Name: "api", URL: "https://api.example.com/mcp"},
			wantHits: 0,
		},
		{
			name:     "localhost URL allowed",
			server:   parser.Server{Name: "dev", URL: "http://127.0.0.1:8080/mcp"},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP005{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			if tc.wantHits == 1 {
				if got[0].RuleID != "MCP005" || got[0].Severity != SeverityError {
					t.Errorf("unexpected finding metadata: %+v", got[0])
				}
			}
		})
	}
}
