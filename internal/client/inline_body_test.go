package client

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestPHPStyleInlineBodyReachesUpstream pins the framing difference between the
// two server implementations.
//
// The Go server sends request headers in the first binary frame and streams the
// body as later frames. The PHP server sends the WHOLE serialized request —
// headers and body — in that first frame (Message::toString in
// TunnelMessageController) and then sends nothing more for a Content-Length
// request. The client used to parse the first frame and discard the remainder,
// so against the PHP server every POST with a body hung: the upstream waited on
// Content-Length bytes that had already been thrown away. GETs were unaffected,
// which is why tunnels looked healthy until the first webhook.
//
// This drives the seam directly: a request frame with the body inline, and the
// assertion that the upstream sees it.
func TestPHPStyleInlineBodyReachesUpstream(t *testing.T) {
	const body = `{"type":"payment_intent.succeeded"}`
	raw := "POST /webhooks/stripe HTTP/1.1\r\n" +
		"Host: shop.example.com\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: " + fmt.Sprint(len(body)) + "\r\n" +
		"\r\n" + body

	// Exactly what handleProxy does with a request frame.
	br := bufio.NewReader(strings.NewReader(raw))
	parsed, err := http.ReadRequest(br)
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	inline, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("drain: %v", err)
	}
	if string(inline) != body {
		t.Fatalf("inline remainder = %q, want %q — the body was dropped on the floor", inline, body)
	}

	// No further frames ever arrive, so the streamed source stays empty: the
	// body must come entirely from the inline remainder.
	empty, emptyW := io.Pipe()
	emptyW.Close()
	var src io.Reader = empty
	if len(inline) > 0 {
		src = io.MultiReader(bytes.NewReader(inline), empty)
	}
	setRequestBody(parsed, src)

	got, err := io.ReadAll(parsed.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(got) != body {
		t.Fatalf("upstream body = %q, want %q", got, body)
	}
}
