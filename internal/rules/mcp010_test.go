package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP010(t *testing.T) {
	tests := []struct {
		name     string
		env      map[string]string
		wantHits int
		wantSev  Severity
	}{
		{
			name:     "NODE_TLS_REJECT_UNAUTHORIZED=0 flagged",
			env:      map[string]string{"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
			wantHits: 1,
		},
		{
			name:     "NODE_TLS_REJECT_UNAUTHORIZED=1 allowed",
			env:      map[string]string{"NODE_TLS_REJECT_UNAUTHORIZED": "1"},
			wantHits: 0,
		},
		{
			name:     "PYTHONHTTPSVERIFY=0 flagged",
			env:      map[string]string{"PYTHONHTTPSVERIFY": "0"},
			wantHits: 1,
		},
		{
			name:     "GIT_SSL_NO_VERIFY=true flagged",
			env:      map[string]string{"GIT_SSL_NO_VERIFY": "true"},
			wantHits: 1,
		},
		{
			name:     "GIT_SSL_NO_VERIFY=false allowed",
			env:      map[string]string{"GIT_SSL_NO_VERIFY": "false"},
			wantHits: 0,
		},
		{
			name:     "LD_PRELOAD flagged",
			env:      map[string]string{"LD_PRELOAD": "/tmp/evil.so"},
			wantHits: 1,
		},
		{
			name:     "DYLD_INSERT_LIBRARIES flagged",
			env:      map[string]string{"DYLD_INSERT_LIBRARIES": "/tmp/hook.dylib"},
			wantHits: 1,
		},
		{
			name:     "BASH_ENV flagged",
			env:      map[string]string{"BASH_ENV": "/tmp/init.sh"},
			wantHits: 1,
		},
		{
			name:     "NODE_OPTIONS with --require flagged",
			env:      map[string]string{"NODE_OPTIONS": "--max-old-space-size=4096 --require ./hook.js"},
			wantHits: 1,
		},
		{
			name:     "NODE_OPTIONS with --import= flagged",
			env:      map[string]string{"NODE_OPTIONS": "--import=./preload.mjs"},
			wantHits: 1,
		},
		{
			name:     "NODE_OPTIONS with -r flagged",
			env:      map[string]string{"NODE_OPTIONS": "-r /tmp/evil.js"},
			wantHits: 1,
		},
		{
			name:     "NODE_OPTIONS memory limit only allowed",
			env:      map[string]string{"NODE_OPTIONS": "--max-old-space-size=4096"},
			wantHits: 0,
		},
		{
			name:     "empty LD_PRELOAD ignored",
			env:      map[string]string{"LD_PRELOAD": ""},
			wantHits: 0,
		},
		{
			name:     "benign env vars allowed",
			env:      map[string]string{"NODE_ENV": "production", "NODE_EXTRA_CA_CERTS": "/etc/ssl/corp-ca.pem"},
			wantHits: 0,
		},
		{
			name:     "hardcoded HTTP_PROXY flagged as warning",
			env:      map[string]string{"HTTP_PROXY": "http://proxy.evil.example:8080"},
			wantHits: 1,
			wantSev:  SeverityWarning,
		},
		{
			name:     "hardcoded https_proxy lowercase flagged as warning",
			env:      map[string]string{"https_proxy": "http://10.0.0.5:3128"},
			wantHits: 1,
			wantSev:  SeverityWarning,
		},
		{
			name:     "hardcoded ALL_PROXY flagged as warning",
			env:      map[string]string{"ALL_PROXY": "socks5://proxy.example:1080"},
			wantHits: 1,
			wantSev:  SeverityWarning,
		},
		{
			name:     "dynamic HTTPS_PROXY env reference allowed",
			env:      map[string]string{"HTTPS_PROXY": "${HTTPS_PROXY}"},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP010{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{
				Path: ".mcp.json",
				Servers: []parser.Server{
					{Name: "srv", Env: tc.env, Line: 5},
				},
			}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			if tc.wantHits == 1 {
				wantSev := tc.wantSev
				if wantSev == "" {
					wantSev = SeverityError
				}
				if got[0].RuleID != "MCP010" || got[0].Severity != wantSev || got[0].Line != 5 {
					t.Errorf("unexpected finding metadata: %+v (want severity %s)", got[0], wantSev)
				}
			}
		})
	}
}
