package client

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"dnstoolkit/internal/dnsmsg"
)

// Over DoH the query is the one that was asked for, as over the other transports.
func TestDoHKeepsTheFormOfTheQuery(t *testing.T) {
	var got *dnsmsg.Message
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodGet {
			raw, _ = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		}
		m, err := dnsmsg.Unpack(raw)
		if err != nil {
			t.Error(err)
			return
		}
		got = m
		raw[2] |= 0x80
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(raw)
	}))
	defer srv.Close()
	c := &Client{DoHURL: srv.URL + "/dns-query", Insecure: true, Timeout: 5 * time.Second}
	for _, post := range []bool{false, true} {
		got = nil
		_, _, err := c.ExchangeDoH(QuerySpec{Name: "a.test", Type: dnsmsg.TypeA, RD: true, CD: true, AD: true, EDNS: true, DO: true, UDPSize: 4096, Z: 1}, post)
		if err != nil || got == nil {
			t.Fatal(err)
		}
		opt := got.Additionals[0]
		if got.ID != 0 || got.Flags != dnsmsg.FlagRD|dnsmsg.FlagCD|dnsmsg.FlagAD || opt.Class != 4096 || opt.TTL != 0x8001 {
			t.Errorf("post %v: ID %d, flags %#x, OPT class %d, TTL %#x", post, got.ID, got.Flags, opt.Class, opt.TTL)
		}
	}
}
