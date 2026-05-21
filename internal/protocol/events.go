// Package protocol defines the wire-level event types and JSON codec for
// the expose tunnel control channel. See docs/protocol.md for the spec.
//
// The package is transport-agnostic. A WebSocket library plug-in implements
// the FrameTransport interface defined in conn.go; this package only knows
// how to encode/decode JSON envelopes and track the JSON-vs-raw dispatch
// flip described in docs/protocol.md §3.
package protocol

// Control-channel event names.
//
// Client → server events are sent on the long-lived control WS or on a
// short-lived proxy WS during the per-request handshake. Server → client
// events are pushed from the server at any time after authentication.
const (
	EventAuthenticate     = "authenticate"
	EventRegisterProxy    = "registerProxy"
	EventRegisterTCPProxy = "registerTcpProxy"
	EventPong             = "pong"

	EventAuthenticated              = "authenticated"
	EventAuthenticationFailed       = "authenticationFailed"
	EventSubdomainTaken             = "subdomainTaken"
	EventCreateProxy                = "createProxy"
	EventCreateTCPProxy             = "createTcpProxy"
	EventSetMaximumConnectionLength = "setMaximumConnectionLength"
	EventCloseWithoutReconnect      = "closeWithoutReconnect"
	EventError                      = "error"
	EventInfo                       = "info"
	EventWarning                    = "warning"
)

// Tunnel types accepted in the authenticate event's "type" field.
const (
	TunnelHTTP = "http"
	TunnelTCP  = "tcp"
)

// AuthenticateHTTP is the data payload for an HTTP-tunnel authenticate event.
// See docs/protocol.md §5.1.
type AuthenticateHTTP struct {
	Type       string `json:"type"`
	Host       string `json:"host"`
	Subdomain  string `json:"subdomain,omitempty"`
	ServerHost string `json:"server_host,omitempty"`
}

// AuthenticateTCP is the data payload for a TCP-port-share authenticate event.
// See docs/protocol.md §5.2.
type AuthenticateTCP struct {
	Type string `json:"type"`
	Port int    `json:"port"`
}

// RegisterProxy is sent from a fresh proxy WS to bind it to the request_id
// from a prior createProxy event. See docs/protocol.md §5.3.
type RegisterProxy struct {
	RequestID string `json:"request_id"`
	ClientID  string `json:"client_id"`
}

// RegisterTCPProxy mirrors RegisterProxy for TCP port shares.
// See docs/protocol.md §5.4.
type RegisterTCPProxy struct {
	TCPRequestID string `json:"tcp_request_id"`
	ClientID     string `json:"client_id"`
}

// AuthenticatedUser is the user-flags payload nested under Authenticated.
// PHP ships these as 0/1 ints, not bools, so we keep them as int to round-trip.
type AuthenticatedUser struct {
	ID                   int `json:"id"`
	CanSpecifySubdomains int `json:"can_specify_subdomains,omitempty"`
	CanSpecifyDomains    int `json:"can_specify_domains,omitempty"`
	CanShareTCPPorts     int `json:"can_share_tcp_ports,omitempty"`
}

// Authenticated is sent by the server on successful authenticate.
// Port and SharedPort are populated only for TCP tunnels.
// See docs/protocol.md §6.1.
type Authenticated struct {
	Message    string            `json:"message"`
	Subdomain  string            `json:"subdomain,omitempty"`
	ServerHost string            `json:"server_host,omitempty"`
	User       AuthenticatedUser `json:"user"`
	ClientID   string            `json:"client_id"`
	Port       int               `json:"port,omitempty"`
	SharedPort int               `json:"shared_port,omitempty"`
}

// CreateProxy is pushed by the server every time a public HTTP request lands
// on the client's subdomain. The client is expected to dial a new WS and
// reply with RegisterProxy. See docs/protocol.md §6.2.
type CreateProxy struct {
	Host      string `json:"host"`
	Subdomain string `json:"subdomain"`
	RequestID string `json:"request_id"`
	ClientID  string `json:"client_id"`
}

// CreateTCPProxy is the TCP counterpart of CreateProxy.
// See docs/protocol.md §6.3.
type CreateTCPProxy struct {
	Port         int    `json:"port"`
	TCPRequestID string `json:"tcp_request_id"`
	ClientID     string `json:"client_id"`
}

// SetMaximumConnectionLength is pushed once at session start when the server
// has a non-zero maximum_connection_length configured. Length is minutes.
// See docs/protocol.md §6.4.
type SetMaximumConnectionLength struct {
	Length int `json:"length"`
}

// Message is the shared payload shape for the simple text-bearing events
// (authenticationFailed, subdomainTaken, closeWithoutReconnect, error, info,
// warning). See docs/protocol.md §6.5–6.9.
type Message struct {
	Message string `json:"message"`
}
