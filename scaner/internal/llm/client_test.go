package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientAccumulatesUsage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]string{"role": "assistant", "content": `{"ok":true}`}},
			},
			"usage": map[string]any{
				"prompt_tokens":            10,
				"completion_tokens":        4,
				"total_tokens":             14,
				"prompt_cache_hit_tokens":  6,
				"prompt_cache_miss_tokens": 4,
			},
		})
	}))
	t.Cleanup(server.Close)

	client := &Client{BaseURL: server.URL, APIKey: "test-key", Model: "test-model"}
	for i := 0; i < 2; i++ {
		result, err := client.ChatWithUsage(context.Background(), []Message{{Role: "user", Content: "hi"}})
		if err != nil {
			t.Fatal(err)
		}
		if result.Usage.TotalTokens != 14 {
			t.Fatalf("per-call total tokens=%d, want 14", result.Usage.TotalTokens)
		}
	}
	usage := client.Usage()
	if usage.PromptTokens != 20 || usage.CompletionTokens != 8 || usage.TotalTokens != 28 {
		t.Fatalf("usage=%+v, want prompt=20 completion=8 total=28", usage)
	}
	if usage.PromptCacheHitTokens != 12 || usage.PromptCacheMissTokens != 8 {
		t.Fatalf("cache usage=%+v, want hit=12 miss=8", usage)
	}
}
