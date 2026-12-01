package api

import "testing"

func TestMCPURL(t *testing.T) {
	cases := map[string]string{
		"https://api.vulnfox.ai/v1":                "https://mcp.vulnfox.ai/mcp",
		"https://api.vulnfox.ai/v1/":               "https://mcp.vulnfox.ai/mcp",
		"https://d2gpzjc6l73fct.cloudfront.net/v1": "https://d2gpzjc6l73fct.cloudfront.net/mcp",
		"http://localhost:8080/v1":                 "http://localhost:8080/mcp",
	}
	for in, want := range cases {
		if got := MCPURL(in); got != want {
			t.Errorf("MCPURL(%q) = %q, want %q", in, got, want)
		}
	}
}
