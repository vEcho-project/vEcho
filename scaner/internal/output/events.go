package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"vecho_final/scaner/internal/model"
)

type EventBus struct {
	sessionID string
	stdout    io.Writer
	file      *os.File
	format    string
	mu        sync.Mutex
}

func NewEventBus(sessionID, eventsPath, format string, stdout io.Writer) (*EventBus, error) {
	f, err := os.OpenFile(eventsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if stdout == nil {
		stdout = io.Discard
	}
	return &EventBus{sessionID: sessionID, stdout: stdout, file: f, format: format}, nil
}

func (b *EventBus) Close() error {
	if b == nil || b.file == nil {
		return nil
	}
	return b.file.Close()
}

func (b *EventBus) Emit(event model.Event) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	}
	if event.SessionID == "" {
		event.SessionID = b.sessionID
	}
	line, err := json.Marshal(event)
	if err != nil {
		return err
	}
	if _, err := b.file.Write(append(line, '\n')); err != nil {
		return err
	}
	if b.format == "ndjson" {
		_, err = b.stdout.Write(append(line, '\n'))
		return err
	}
	return nil
}

func WriteJSON(path string, value interface{}) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func AppendNDJSON(path string, value interface{}) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%s\n", line)
	return err
}
