package memorymcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"vecho_final/scaner/internal/config"
)

type Client struct {
	Enabled bool
	URL     string
	Project string
	Timeout time.Duration
}

func New(cfg config.MemoryMCP) *Client {
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Client{Enabled: cfg.Enabled, URL: cfg.URL, Project: cfg.Project, Timeout: timeout}
}

func (c *Client) QueryKnowledge(ctx context.Context, query string) (string, error) {
	return c.call(ctx, "query_knowledge", map[string]any{"query": query})
}

func (c *Client) GetDocument(ctx context.Context, path string) (string, error) {
	return c.call(ctx, "get_document", map[string]any{"file_path": path, "source": "kb"})
}

func (c *Client) call(ctx context.Context, tool string, args map[string]any) (string, error) {
	if c == nil || !c.Enabled || strings.TrimSpace(c.URL) == "" {
		return "", nil
	}
	body, err := json.Marshal(map[string]any{"tool": tool, "arguments": args})
	if err != nil {
		return "", err
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(c.Project) != "" {
		req.Header.Set("project", c.Project)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("memory mcp status %d: %s", resp.StatusCode, trim(data))
	}
	var decoded struct {
		OK      bool   `json:"ok"`
		Content string `json:"content"`
		Result  any    `json:"result"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return string(data), nil
	}
	if decoded.Error != "" && !decoded.OK {
		return "", fmt.Errorf("memory mcp error: %s", decoded.Error)
	}
	if decoded.Content != "" {
		return decoded.Content, nil
	}
	if decoded.Result != nil {
		encoded, _ := json.Marshal(decoded.Result)
		return string(encoded), nil
	}
	return string(data), nil
}

func trim(data []byte) string {
	s := strings.TrimSpace(string(data))
	if len(s) > 500 {
		return s[:500] + "..."
	}
	return s
}
