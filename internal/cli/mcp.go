package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/api"
)

func (a *app) mcpCmd() *cobra.Command {
	c := &cobra.Command{Use: "mcp", Short: "Model Context Protocol server for AI agents"}
	var endpoint string
	serve := &cobra.Command{
		Use:   "serve",
		Short: "Serve VulnFox MCP over stdio (a proxy to the remote server with your key)",
		Long: "Serve VulnFox MCP over stdio for clients that only speak stdio. Each JSON-RPC message\n" +
			"is forwarded to the remote VulnFox MCP server with your API key, so the tools are\n" +
			"always the server's current ones.\n\n" +
			"Clients that speak Streamable HTTP can connect to the remote server directly instead.",
		Example: `  claude mcp add vulnfox -- vulnfox mcp serve

  # Cursor / other clients (mcp.json):
  {"mcpServers": {"vulnfox": {"command": "vulnfox", "args": ["mcp", "serve"]}}}`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cl, err := a.keyed()
			if err != nil {
				return err
			}
			if endpoint == "" {
				endpoint = a.env.Getenv("VULNFOX_MCP_URL")
			}
			if endpoint == "" {
				endpoint = api.MCPURL(a.base())
			}
			p := &proxy{url: endpoint, key: cl.Key, ua: cl.UserAgent(), http: &http.Client{Timeout: 120 * time.Second}}
			return p.serve(cmd.Context(), a.env.Stdin, a.env.Stdout)
		},
	}
	serve.Flags().StringVar(&endpoint, "url", "", "remote MCP endpoint (default: derived from --api, or $VULNFOX_MCP_URL)")
	c.AddCommand(serve)
	return c
}

// proxy forwards newline-delimited JSON-RPC from stdio to a Streamable HTTP MCP server.
type proxy struct {
	url, key, ua string
	http         *http.Client

	mu      sync.Mutex // guards version and writes to out
	version string     // negotiated protocol version, sent as MCP-Protocol-Version
}

const maxMessage = 16 << 20

func (p *proxy) serve(ctx context.Context, in io.Reader, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), maxMessage)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		msg := append([]byte(nil), line...)
		// initialize runs alone: later requests need the negotiated version.
		if isInitialize(msg) {
			wg.Wait()
			p.handle(ctx, msg, out)
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			p.handle(ctx, msg, out)
		}()
	}
	wg.Wait()
	return sc.Err()
}

type rpcMsg struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

func isInitialize(b []byte) bool {
	var m rpcMsg
	return json.Unmarshal(b, &m) == nil && m.Method == "initialize"
}

// handle forwards one message (or batch, one by one) and writes any answer.
func (p *proxy) handle(ctx context.Context, msg []byte, out io.Writer) {
	if msg[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal(msg, &batch); err != nil {
			p.write(out, rpcError(nil, -32700, "parse error"))
			return
		}
		var answers []json.RawMessage
		for _, m := range batch {
			answers = append(answers, p.forward(ctx, m)...)
		}
		if len(answers) > 0 {
			b, _ := json.Marshal(answers)
			p.write(out, b)
		}
		return
	}
	for _, a := range p.forward(ctx, msg) {
		p.write(out, a)
	}
}

func (p *proxy) write(out io.Writer, b []byte) {
	var buf bytes.Buffer
	if json.Compact(&buf, b) != nil {
		return
	}
	buf.WriteByte('\n')
	p.mu.Lock()
	defer p.mu.Unlock()
	_, _ = out.Write(buf.Bytes())
}

// forward posts one JSON-RPC message and returns the server's answers (none for notifications).
func (p *proxy) forward(ctx context.Context, msg []byte) []json.RawMessage {
	var m rpcMsg
	if err := json.Unmarshal(msg, &m); err != nil {
		return []json.RawMessage{rpcError(nil, -32700, "parse error")}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(msg))
	if err != nil {
		return p.fail(m, err.Error())
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+p.key)
	req.Header.Set("User-Agent", p.ua)
	p.mu.Lock()
	if p.version != "" {
		req.Header.Set("MCP-Protocol-Version", p.version)
	}
	p.mu.Unlock()
	resp, err := p.http.Do(req)
	if err != nil {
		return p.fail(m, "VulnFox MCP unreachable: "+err.Error())
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMessage))
	if err != nil {
		return p.fail(m, err.Error())
	}
	var answers []json.RawMessage
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		for _, l := range strings.Split(string(body), "\n") {
			if d, ok := strings.CutPrefix(l, "data:"); ok && json.Valid([]byte(strings.TrimSpace(d))) {
				answers = append(answers, json.RawMessage(strings.TrimSpace(d)))
			}
		}
	} else if len(bytes.TrimSpace(body)) > 0 && json.Valid(body) {
		var probe map[string]any
		if json.Unmarshal(body, &probe) == nil && probe["jsonrpc"] != nil {
			answers = append(answers, body)
		}
	}
	if resp.StatusCode/100 != 2 && len(answers) == 0 {
		detail := strings.TrimSpace(string(body))
		if len(detail) > 200 {
			detail = detail[:200]
		}
		return p.fail(m, fmt.Sprintf("VulnFox MCP answered HTTP %d: %s", resp.StatusCode, detail))
	}
	if m.Method == "initialize" {
		for _, a := range answers {
			var r struct {
				Result struct {
					ProtocolVersion string `json:"protocolVersion"`
				} `json:"result"`
			}
			if json.Unmarshal(a, &r) == nil && r.Result.ProtocolVersion != "" {
				p.mu.Lock()
				p.version = r.Result.ProtocolVersion
				p.mu.Unlock()
			}
		}
	}
	return answers
}

// fail answers a request with a JSON-RPC error (notifications get nothing back).
func (p *proxy) fail(m rpcMsg, msg string) []json.RawMessage {
	if len(m.ID) == 0 || m.Method == "" {
		return nil
	}
	return []json.RawMessage{rpcError(m.ID, -32603, msg)}
}

func rpcError(id json.RawMessage, code int, msg string) json.RawMessage {
	if id == nil {
		id = json.RawMessage("null")
	}
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg},
	})
	return b
}
