package protocol

import (
	"encoding/json"
	"fmt"
)

// Envelope is the outer JSON shape for every control-channel text frame:
//
//	{ "event": "<name>", "data": { ... } }
type Envelope struct {
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}

// Encode serializes (event, data) as a JSON envelope ready to be written as
// a WebSocket text frame.
func Encode(event string, data any) ([]byte, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("protocol: marshal data for %q: %w", event, err)
	}
	out, err := json.Marshal(Envelope{Event: event, Data: raw})
	if err != nil {
		return nil, fmt.Errorf("protocol: marshal envelope %q: %w", event, err)
	}
	return out, nil
}

// Decode parses a control-channel text frame into an Envelope.
func Decode(payload []byte) (Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return Envelope{}, fmt.Errorf("protocol: decode envelope: %w", err)
	}
	if env.Event == "" {
		return Envelope{}, fmt.Errorf("protocol: envelope missing event")
	}
	return env, nil
}

// DecodeAs unmarshals env.Data into out. Returns nil if env.Data is empty.
func DecodeAs(env Envelope, out any) error {
	if len(env.Data) == 0 {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("protocol: decode data for %q: %w", env.Event, err)
	}
	return nil
}
