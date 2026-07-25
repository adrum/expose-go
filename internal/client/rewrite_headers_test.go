package client

import (
	"net/http"
	"testing"
)

func TestBodyless(t *testing.T) {
	tests := []struct {
		method string
		status int
		want   bool
	}{
		{http.MethodHead, 200, true},
		{http.MethodGet, 200, false},
		{http.MethodGet, http.StatusNoContent, true},
		{http.MethodGet, http.StatusNotModified, true},
		{http.MethodGet, 100, true},
		{http.MethodPost, 201, false},
		{http.MethodHead, 404, true},
	}
	for _, tc := range tests {
		if got := bodyless(tc.method, tc.status); got != tc.want {
			t.Errorf("bodyless(%q, %d) = %v, want %v", tc.method, tc.status, got, tc.want)
		}
	}
}
