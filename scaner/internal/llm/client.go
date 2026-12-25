package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type Client struct {
	BaseURL    string
	APIKey     string
	Model      string
	HTTPClient *http.Client

	mu    sync.Mutex
	usage Usage
}

type Usage struct {
	PromptTokens          int64 `json:"prompt_tokens,omitempty"`
	CompletionTokens      int64 `json:"completion_tokens,omitempty"`
	TotalTokens           int64 `json:"total_tokens,omitempty"`
	PromptCacheHitTokens  int64 `json:"prompt_cache_hit_tokens,omitempty"`
	PromptCacheMissTokens int64 `json:"prompt_cache_miss_tokens,omitempty"`
	ReasoningTokens       int64 `json:"reasoning_tokens,omitempty"`
}

type ChatResult struct {
	Content string `json:"content"`
	Usage   Usage  `json:"usage,omitempty"`
}

type chatRequest struct {
	Model       string    `json:"model"`
	Messages    []Message `json:"messages"`
	Temperature float64   `json:"temperature,omitempty"`
}

type chatResponse struct {
	Choices []struct {
		Message Message `json:"message"`
	} `json:"choices"`
	Usage Usage `json:"usage,omitempty"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type,omitempty"`
	} `json:"error,omitempty"`
}

func (c *Client) Chat(ctx context.Context, messages []Message) (string, error) {
	result, err := c.ChatWithUsage(ctx, messages)
	if err != nil {
		return "", err
	}
	return result.Content, nil
}

func (c *Client) ChatWithUsage(ctx context.Context, messages []Message) (ChatResult, error) {
	if strings.TrimSpace(c.APIKey) == "" {
		return ChatResult{}, fmt.Errorf("missing API key")
	}
	httpClient := c.httpClient()
	body, err := json.Marshal(chatRequest{Model: c.Model, Messages: messages, Temperature: 0.1})
	if err != nil {
		return ChatResult{}, err
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL, bytes.NewReader(body))
		if err != nil {
			return ChatResult{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = err
		} else {
			data, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if readErr != nil {
				return ChatResult{}, readErr
			}
			if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
				lastErr = fmt.Errorf("llm status %d: %s", resp.StatusCode, trimForError(data))
			} else if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return ChatResult{}, fmt.Errorf("llm status %d: %s", resp.StatusCode, trimForError(data))
			} else {
				var decoded chatResponse
				if err := json.Unmarshal(data, &decoded); err != nil {
					return ChatResult{}, err
				}
				if decoded.Error != nil {
					return ChatResult{}, fmt.Errorf("llm error: %s", decoded.Error.Message)
				}
				if len(decoded.Choices) == 0 {
					return ChatResult{}, fmt.Errorf("llm returned no choices")
				}
				c.addUsage(decoded.Usage)
				return ChatResult{Content: decoded.Choices[0].Message.Content, Usage: decoded.Usage}, nil
			}
		}
		select {
		case <-ctx.Done():
			return ChatResult{}, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * time.Second):
		}
	}
	return ChatResult{}, lastErr
}

func (c *Client) Usage() Usage {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.usage
}

func (c *Client) httpClient() *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.HTTPClient == nil {
		// The per-call context owns the deadline; a shorter client timeout can
		// cancel long model generations and waste the remaining budget on retries.
		c.HTTPClient = &http.Client{}
	}
	return c.HTTPClient
}

func (c *Client) addUsage(usage Usage) {
	if usage.IsZero() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.usage.Add(usage)
}

func (u *Usage) Add(other Usage) {
	u.PromptTokens += other.PromptTokens
	u.CompletionTokens += other.CompletionTokens
	u.TotalTokens += other.TotalTokens
	u.PromptCacheHitTokens += other.PromptCacheHitTokens
	u.PromptCacheMissTokens += other.PromptCacheMissTokens
	u.ReasoningTokens += other.ReasoningTokens
}

func (u Usage) IsZero() bool {
	return u.PromptTokens == 0 &&
		u.CompletionTokens == 0 &&
		u.TotalTokens == 0 &&
		u.PromptCacheHitTokens == 0 &&
		u.PromptCacheMissTokens == 0 &&
		u.ReasoningTokens == 0
}

func trimForError(data []byte) string {
	s := strings.TrimSpace(string(data))
	if len(s) > 500 {
		return s[:500] + "..."
	}
	return s
}
