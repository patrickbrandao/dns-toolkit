package tsig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/dnsmsg"
)

const secret = "c2VjcmV0IGZvciB0aGUgdGVzdHM="

func TestSignAndVerify(t *testing.T) {
	now := time.Now()
	for alg := range algorithms {
		key, err := ParseKey(alg + ":Key.Test:" + secret)
		if err != nil {
			t.Fatal(err)
		}
		q, _ := dnsmsg.NewQuery(7, "www.example.test", dnsmsg.TypeA)
		q.AddOPT(1232, false, 0, 0, nil)
		raw, _ := q.Pack()
		signed, mac := key.Sign(raw, nil, now)
		req, err := dnsmsg.Unpack(signed)
		if err != nil {
			t.Fatal(err)
		}
		sign, ok := key.Server(req, now)
		if !ok {
			t.Fatalf("%s: the query was not accepted", alg)
		}
		resp, err := dnsmsg.Unpack(sign(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := NewVerifier(key, mac).Check(resp, now); err != nil {
			t.Errorf("%s: %v", alg, err)
		}
		if err := NewVerifier(key, mac).Check(resp, now.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "clock") {
			t.Errorf("%s: wrong clock: %v", alg, err)
		}
		if NewVerifier(key, mac[1:]).Check(resp, now) == nil {
			t.Errorf("%s: an answer to another query was accepted", alg)
		}
		other, _ := ParseKey(alg + ":key.test:AAAA")
		if _, ok := other.Server(req, now); ok {
			t.Errorf("%s: the wrong secret was accepted", alg)
		}
		plain, _ := dnsmsg.Unpack(raw)
		if err := NewVerifier(key, mac).Check(plain, now); err != ErrUnsigned {
			t.Errorf("%s: unsigned answer: %v", alg, err)
		}
	}
}

func TestLoad(t *testing.T) {
	file := filepath.Join(t.TempDir(), "key")
	for text, alg := range map[string]string{
		"key \"k.test\" {\n\talgorithm hmac-sha512;\n\tsecret \"" + secret + "\";\n};\n": "hmac-sha512",
		"hmac-sha1:k.test:" + secret + "\n":                                              "hmac-sha1",
		"k.test:" + secret:                                                               "hmac-sha256",
	} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		k, err := Load("", file)
		if err != nil || k.Algorithm != alg || k.Name != "k.test" {
			t.Errorf("%q: %+v, %v", text, k, err)
		}
	}
	for _, bad := range []string{"k", "hmac-none:k:" + secret, "k:???", "k:"} {
		if _, err := ParseKey(bad); err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
