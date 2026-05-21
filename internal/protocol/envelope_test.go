package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEncodeProducesEnvelopeShape(t *testing.T) {
	got, err := Encode(EventAuthenticate, AuthenticateHTTP{
		Type:       TunnelHTTP,
		Host:       "127.0.0.1:3000",
		Subdomain:  "myapp",
		ServerHost: "expose.example.com",
	})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	// Outer envelope must have exactly {"event": ..., "data": {...}}.
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(got, &probe); err != nil {
		t.Fatalf("envelope is not JSON: %v", err)
	}
	if string(probe["event"]) != `"authenticate"` {
		t.Errorf("event = %s, want \"authenticate\"", probe["event"])
	}
	if !strings.Contains(string(probe["data"]), `"subdomain":"myapp"`) {
		t.Errorf("data missing subdomain field: %s", probe["data"])
	}
}

func TestDecodeRoundTrip(t *testing.T) {
	payload, err := Encode(EventCreateProxy, CreateProxy{
		Host:      "127.0.0.1:3000",
		Subdomain: "abc",
		RequestID: "req-1",
		ClientID:  "cli-1",
	})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	env, err := Decode(payload)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if env.Event != EventCreateProxy {
		t.Fatalf("event = %q, want %q", env.Event, EventCreateProxy)
	}
	var got CreateProxy
	if err := DecodeAs(env, &got); err != nil {
		t.Fatalf("DecodeAs: %v", err)
	}
	want := CreateProxy{Host: "127.0.0.1:3000", Subdomain: "abc", RequestID: "req-1", ClientID: "cli-1"}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestDecodeRejectsMissingEvent(t *testing.T) {
	if _, err := Decode([]byte(`{"data":{}}`)); err == nil {
		t.Fatal("expected error for envelope without event")
	}
}

func TestDecodeRejectsMalformedJSON(t *testing.T) {
	if _, err := Decode([]byte(`not json`)); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

func TestDecodeAsNilDataReturnsNoError(t *testing.T) {
	env := Envelope{Event: EventPong}
	var msg Message
	if err := DecodeAs(env, &msg); err != nil {
		t.Fatalf("DecodeAs on empty data: %v", err)
	}
}

// Reference frames mirroring the PHP server's actual wire output, so the
// Go types stay byte-compatible with the reference implementation.
func TestDecodeAuthenticatedFrame(t *testing.T) {
	frame := []byte(`{"event":"authenticated","data":{` +
		`"message":"Thank you for using expose.",` +
		`"subdomain":"abc123",` +
		`"server_host":"expose.example.com",` +
		`"user":{"id":1,"can_specify_subdomains":1,"can_specify_domains":1,"can_share_tcp_ports":1},` +
		`"client_id":"60f7b2c1d8a4e"}}`)
	env, err := Decode(frame)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	var auth Authenticated
	if err := DecodeAs(env, &auth); err != nil {
		t.Fatalf("DecodeAs: %v", err)
	}
	if auth.Subdomain != "abc123" || auth.User.CanShareTCPPorts != 1 || auth.ClientID != "60f7b2c1d8a4e" {
		t.Fatalf("unexpected decoded value: %+v", auth)
	}
}

func TestDecodeAuthenticatedTCPFrame(t *testing.T) {
	frame := []byte(`{"event":"authenticated","data":{` +
		`"message":"TCP tunnel established.",` +
		`"user":{"id":1,"can_share_tcp_ports":1},` +
		`"port":8080,"shared_port":52341,"client_id":"cli-tcp"}}`)
	env, err := Decode(frame)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	var auth Authenticated
	if err := DecodeAs(env, &auth); err != nil {
		t.Fatalf("DecodeAs: %v", err)
	}
	if auth.Port != 8080 || auth.SharedPort != 52341 {
		t.Fatalf("TCP fields missing: %+v", auth)
	}
}
