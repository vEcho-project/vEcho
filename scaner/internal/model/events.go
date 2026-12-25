package model

import "time"

type Event struct {
	Type      string      `json:"type"`
	Time      time.Time   `json:"time"`
	SessionID string      `json:"session_id,omitempty"`
	BlockID   string      `json:"block_id,omitempty"`
	Tool      string      `json:"tool,omitempty"`
	Seed      *Seed       `json:"seed,omitempty"`
	Data      interface{} `json:"data,omitempty"`
	Message   string      `json:"message,omitempty"`
	Error     string      `json:"error,omitempty"`
}
