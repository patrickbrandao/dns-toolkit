package monitorapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/monitor"
	"dnstoolkit/internal/sensor"
)

const token = "0123456789abcdef"

func sample() Status {
	r := monitor.Result{Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Sensor: "s", Target: "a.test", Reason: "timeout"}
	return Status{Version: "1", Events: []monitor.Event{{Event: monitor.Failure, Result: r, DownSince: r.Time}},
		Sensors: []monitor.SensorStatus{{Health: monitor.HealthDown,
			Sensor:  sensor.Sensor{Name: "s", Kind: sensor.Recursive, Server: "192.0.2.1", Names: []string{"a.test"}, Interval: sensor.Duration(time.Minute)},
			Targets: []monitor.TargetStatus{{Target: "a.test", Health: monitor.HealthDown, Last: &r}}}}}
}

func TestClientReadsStatus(t *testing.T) {
	srv := httptest.NewServer(http.StripPrefix("/dns", Handler(token, sample)))
	defer srv.Close()
	c, err := NewClient(srv.URL+"/dns/", token)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Status(context.Background())
	if err != nil || !reflect.DeepEqual(got, sample()) {
		t.Errorf("error %v\n got %+v\nwant %+v", err, got, sample())
	}
}

func TestServerRequiresToken(t *testing.T) {
	h := Handler(token, func() Status { t.Error("status read without authorization"); return Status{} })
	for _, auth := range []string{"", "Bearer ", "Bearer wrong", "Basic " + token, token, "Bearer " + token + "x"} {
		req := httptest.NewRequest(http.MethodGet, statusPath, nil)
		req.Header.Set("Authorization", auth)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "sensors") {
			t.Errorf("%q: HTTP %d %s", auth, rec.Code, rec.Body)
		}
	}
	req := httptest.NewRequest(http.MethodPost, statusPath, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: HTTP %d", rec.Code)
	}
}

func TestClientErrors(t *testing.T) {
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { leaked = true }))
	defer other.Close()
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		want error
	}{
		"refused":   {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) }, ErrUnauthorized},
		"not found": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }, ErrNotMonitor},
		"html":      {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, ErrNotMonitor},
		"json":      {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) }, ErrNotMonitor},
		"redirect":  {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, 302) }, ErrNotMonitor},
	} {
		srv := httptest.NewServer(tc.h)
		c, _ := NewClient(srv.URL, token)
		if _, err := c.Status(context.Background()); !errors.Is(err, tc.want) {
			t.Errorf("%s: error %v, want %v", name, err, tc.want)
		}
		srv.Close()
	}
	if leaked {
		t.Error("the client followed a redirect")
	}
}

func TestParseURL(t *testing.T) {
	for in, want := range map[string]string{
		" monitor.test ":            "https://monitor.test",
		"monitor.test:8053":         "https://monitor.test:8053",
		"http://192.0.2.1:8053/":    "http://192.0.2.1:8053",
		"https://x.test/dns/":       "https://x.test/dns",
		"":                          "",
		"ftp://x.test":              "",
		"https://user:pass@x.test/": "",
		"https://x.test/?a=b":       "",
	} {
		if got, err := ParseURL(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestConfig(t *testing.T) {
	for _, c := range []Config{
		{Token: token}, {Listen: "8053", Token: token}, {Listen: "127.0.0.1:0"}, {Listen: "127.0.0.1:0", Token: "short"},
		{Listen: "127.0.0.1:0", Token: token + " x"}, {Listen: "127.0.0.1:0", Token: token, TLSCert: "x"},
		{Listen: "127.0.0.1:0", Token: token, TLSCert: "/missing", TLSKey: "/missing"},
	} {
		if ln, err := c.Open(); err == nil {
			ln.Close()
			t.Errorf("accepted %+v", c)
		}
	}
	for listen, want := range map[string]bool{":1": true, "0.0.0.0:1": true, "192.0.2.1:1": true, "127.0.0.1:1": false, "[::1]:1": false, "localhost:1": false} {
		if got := (Config{Listen: listen}).Exposed(); got != want {
			t.Errorf("%s exposed = %v", listen, got)
		}
	}
	if (Config{Listen: ":1", TLSCert: "x"}).Exposed() {
		t.Error("TLS reported as exposed")
	}
}

// writeCert creates a self-signed certificate for 127.0.0.1.
func writeCert(t *testing.T, cert, key string, serial int64) *x509.CertPool {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "monitor.test"},
		DNSNames: []string{"monitor.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool.AppendCertsFromPEM(pemCert)
	if os.WriteFile(cert, pemCert, 0o600) != nil ||
		os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600) != nil {
		t.Fatal("cannot write the certificate")
	}
	return pool
}

func TestServeTLSUsesRenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Listen: "127.0.0.1:0", Token: token, TLSCert: filepath.Join(dir, "c.pem"), TLSKey: filepath.Join(dir, "k.pem")}
	pool := writeCert(t, cfg.TLSCert, cfg.TLSKey, 1)
	ln, err := cfg.Open()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, token, sample) }()
	get := func(pool *x509.CertPool) error {
		c, err := NewClient("https://"+ln.Addr().String(), token)
		if err != nil {
			t.Fatal(err)
		}
		c.http.Transport = &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "monitor.test"}}
		_, err = c.Status(context.Background())
		return err
	}
	if err := get(pool); err != nil {
		t.Error(err)
	}
	renewed := writeCert(t, cfg.TLSCert, cfg.TLSKey, 2)
	if err := get(renewed); err != nil {
		t.Errorf("renewed certificate not used: %v", err)
	}
	if err := get(pool); err == nil {
		t.Error("untrusted certificate accepted")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop")
	}
}
