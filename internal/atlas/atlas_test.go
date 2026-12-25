package atlas

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
)

const secret = "11111111-2222-3333-4444-555555555555"

var question = answer.Question{Name: "www.example.test", Type: "A"}

// wire is an answer to question: 192.0.2.20, TTL 300.
var wire = "\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x03www\x07example\x04test\x00\x00\x01\x00\x01" +
	"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\x00\x02\x14"

func serve(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &Client{Key: Key{secret}, Base: srv.URL, Poll: 5 * time.Millisecond}
}

func TestKeyIsNeverShown(t *testing.T) {
	k := Key{secret}
	js, _ := json.Marshal(struct{ K Key }{k})
	for _, s := range []string{fmt.Sprint(k), fmt.Sprintf("%v %+v %#v %s %q", k, k, k, k, k), fmt.Sprintf("%+v", Client{Key: k}), fmt.Sprintf("%#v", &Client{Key: k}), string(js)} {
		if strings.Contains(s, "1111") {
			t.Errorf("the key was shown: %s", s)
		}
	}
	// Not even when the service repeats it, or the network fails.
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		fmt.Fprintf(w, `{"error":{"detail":"bad key %s\u001b[31m","errors":[{"source":{"pointer":"/x"},"detail":"no"}]}}`, strings.TrimPrefix(r.Header.Get("Authorization"), "Key "))
	})
	_, err := c.Create(context.Background(), question, []Source{{"region", "europe", 1}}, true)
	if err == nil || strings.Contains(err.Error(), "1111") || strings.Contains(err.Error(), "\x1b") || !strings.Contains(err.Error(), "HTTP 403: bad key (hidden)") || !strings.Contains(err.Error(), "/x no") {
		t.Errorf("%v", err)
	}
	c.Base = "http://127.0.0.1:1"
	if _, err = c.Get(context.Background(), 1); err == nil || strings.Contains(err.Error(), "1111") {
		t.Errorf("%v", err)
	}
}

func TestLoadKey(t *testing.T) {
	file := filepath.Join(t.TempDir(), "key")
	write := func(s string) {
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(KeyVariable, "")
	if k, err := LoadKey(""); err != nil || !k.Empty() {
		t.Errorf("no key: %v", err)
	}
	t.Setenv(KeyVariable, secret)
	if k, err := LoadKey(""); err != nil || k.secret != secret {
		t.Errorf("variable: %v", err)
	}
	write("  " + strings.ToUpper("abcdef00-2222-3333-4444-555555555555") + "\n")
	if k, err := LoadKey(file); err != nil || !strings.HasPrefix(k.secret, "ABCDEF") {
		t.Errorf("file: %v", err)
	}
	for _, bad := range []string{"", "two words of a secret", "short", "secret-with-new\nline-1234567890", strings.Repeat("a", 200)} {
		write(bad)
		_, err := LoadKey(file)
		if err == nil || bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := LoadKey(file + ".none"); err == nil {
		t.Error("a missing file was accepted")
	}
}

func TestParseSources(t *testing.T) {
	for _, c := range []struct {
		list   string
		probes int
		want   string
	}{
		{"", 7, "[{region europe 2} {region americas 2} {region asia 1} {region africa 1} {region oceania 1}]"},
		{"", 2, "[{region europe 1} {region americas 1}]"},
		{"br, US,BR", 5, "[{countries BR 3} {countries US 2}]"},
		{"South_America,DE", 50, "[{region south_america 25} {countries DE 25}]"},
		{"nowhere", 5, ""}, {"BR,US", 1, ""}, {"", 0, ""}, {"", MaxProbes + 1, ""}, {"", -1, ""},
	} {
		got, err := ParseSources(c.list, c.probes)
		if c.want == "" {
			if err == nil {
				t.Errorf("%q %d was accepted: %v", c.list, c.probes, got)
			}
			continue
		}
		if err != nil || fmt.Sprint(got) != c.want {
			t.Errorf("%q %d = %v, %v", c.list, c.probes, got, err)
		}
	}
}

func TestCreate(t *testing.T) {
	var body map[string]any
	var auth, method, path string
	posts, reply, status := 0, `{"measurements":[42]}`, 201
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		posts++
		auth, method, path = r.Header.Get("Authorization"), r.Method, r.URL.Path
		data, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(data, &body)
		w.WriteHeader(status)
		io.WriteString(w, reply)
	})
	from := []Source{{"countries", "BR", 3}}
	id, err := c.Create(context.Background(), question, from, false)
	if err != nil || id != 42 || auth != "Key "+secret || method != "POST" || path != "/measurements/" {
		t.Fatalf("%d, %v, %s %s", id, err, method, path)
	}
	def := body["definitions"].([]any)[0].(map[string]any)
	if body["is_oneoff"] != true || def["is_public"] != false || def["query_argument"] != "www.example.test" || def["use_probe_resolver"] != true ||
		def["query_type"] != "A" || def["include_abuf"] != true || len(body["definitions"].([]any)) != 1 {
		t.Errorf("body: %v", body)
	}
	// An error is not repeated: the credits might be spent twice.
	posts, status, reply = 0, 502, "<html>"
	if _, err = c.Create(context.Background(), question, from, true); err == nil || posts != 1 || !strings.Contains(err.Error(), "may have been created") {
		t.Errorf("%d request(s), %v", posts, err)
	}
	posts, status = 0, 400
	if _, err = c.Create(context.Background(), question, from, true); err == nil || strings.Contains(err.Error(), "may have been created") {
		t.Errorf("%v", err)
	}
	for _, reply = range []string{`{"measurements":[]}`, `{"measurements":[1,2]}`, `{}`, `x`} {
		status = 201
		if _, err = c.Create(context.Background(), question, from, true); err == nil {
			t.Errorf("%s was accepted", reply)
		}
	}
	// What is over the limits, or has no key, does not leave.
	posts = 0
	for _, from := range [][]Source{nil, {{"region", "asia", MaxProbes}, {"region", "europe", 1}}} {
		if _, err = c.Create(context.Background(), question, from, true); err == nil {
			t.Errorf("%v was accepted", from)
		}
	}
	c.Key = Key{}
	if _, err = c.Create(context.Background(), question, from, true); err == nil || posts != 0 {
		t.Errorf("without a key: %d request(s), %v", posts, err)
	}
}

func TestRedirectDoesNotTakeTheKey(t *testing.T) {
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked = true }))
	defer other.Close()
	c := serve(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, 302) })
	if _, err := c.Get(context.Background(), 1); err == nil || leaked {
		t.Errorf("%v, leaked %v", err, leaked)
	}
}

func describe(name string, status, scheduled int) string {
	return fmt.Sprintf(`{"id":42,"type":"dns","query_argument":"%s","query_type":"A","query_class":"IN","use_probe_resolver":true,"is_oneoff":true,"is_public":true,`+
		`"probes_scheduled":%d,"is_all_scheduled":true,"status":{"id":%d,"name":"S"}}`, name, scheduled, status)
}

func TestResults(t *testing.T) {
	abuf := base64.StdEncoding.EncodeToString([]byte(wire))
	cut := []byte(wire)
	cut[2] |= 2
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/probes/") {
			io.WriteString(w, `{"results":[{"id":7,"country_code":"BR","asn_v4":64500},{"id":8,"country_code":"\u001b[","asn_v4":1}]}`)
			return
		}
		fmt.Fprintf(w, `[{"prb_id":9,"dst_addr":"192.0.2.53","result":{"rt":3,"abuf":"%[1]s"}},
			{"prb_id":7,"resultset":[{"dst_addr":"fe80::1%%\u001b[2J","result":{"rt":12.5,"abuf":"%[1]s"}},{"dst_addr":"\u001b[2J","error":{"timeout":5000}},
			{"error":{"getaddrinfo":"no\u001b name"}},{"result":{"abuf":"!!"}},{"result":{"abuf":"AAAA"}},{"result":{"abuf":"%[2]s"}}]},{"prb_id":8}]`,
			abuf, base64.StdEncoding.EncodeToString(cut))
	})
	got, probes, err := c.Results(context.Background(), 42, question)
	if err != nil || len(got) != 8 || probes != 3 {
		t.Fatalf("%d replies of %d probes, %v", len(got), probes, err)
	}
	c.Places(context.Background(), got)
	if a := got[0]; a.Probe != 7 || a.Country != "BR" || a.ASN != 64500 || a.Resolver != "fe80::1" || a.Answer.Rcode != "NOERROR" || a.Answer.LatencyMS != 12.5 ||
		len(a.Answer.Records) != 1 || a.Answer.Records[0].Data != "192.0.2.20" || a.Answer.Records[0].TTL != 300 {
		t.Errorf("%+v", a)
	}
	for i, want := range []string{"", "did not answer the probe in time", "getaddrinfo", "no DNS message", "malformed", "truncated", "no DNS message", ""} {
		if e := got[i].Answer.Error; !strings.Contains(e, want) || want == "" && e != "" || strings.Contains(e+got[i].Resolver+got[i].Country, "\x1b") {
			t.Errorf("%d: %+v", i, got[i])
		}
	}
	if _, _, err = c.Results(context.Background(), 42, answer.Question{Name: "other.test", Type: "A"}); err != nil {
		t.Error(err)
	}
	other, _, _ := c.Results(context.Background(), 42, answer.Question{Name: "other.test", Type: "A"})
	if !strings.Contains(other[0].Answer.Error, "invalid response") {
		t.Errorf("an answer to another question was accepted: %+v", other[0])
	}
}

func TestMatches(t *testing.T) {
	good := Measurement{ID: 1, Type: "dns", Name: "WWW.example.test.", QType: "A", Class: "IN", OwnServer: true, OneOff: true}
	if err := good.Matches(question); err != nil {
		t.Error(err)
	}
	for i, change := range []func(*Measurement){
		func(m *Measurement) { m.Type = "ping" }, func(m *Measurement) { m.Name = "a.test" }, func(m *Measurement) { m.QType = "MX" },
		func(m *Measurement) { m.Class = "CHAOS" }, func(m *Measurement) { m.OwnServer = false }, func(m *Measurement) { m.OneOff = false },
	} {
		m := good
		change(&m)
		if m.Matches(question) == nil {
			t.Errorf("%d was accepted", i)
		}
	}
}

func TestWait(t *testing.T) {
	result := fmt.Sprintf(`{"prb_id":%%d,"result":{"rt":1,"abuf":"%s"}}`, base64.StdEncoding.EncodeToString([]byte(wire)))
	type step struct {
		code   int
		status int
		probes int
	}
	run := func(limit time.Duration, steps ...step) ([]Reply, int, error) {
		var at atomic.Int32
		c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/results/") {
				step := steps[min(int(at.Add(1))-1, len(steps)-1)]
				if step.code == 0 { // the connection is lost
					panic(http.ErrAbortHandler)
				}
				if step.code != 200 {
					w.WriteHeader(step.code)
					return
				}
				io.WriteString(w, describe("www.example.test.", step.status, 2))
				return
			}
			var parts []string
			for i := 0; i < steps[min(int(at.Load()), len(steps))-1].probes; i++ {
				parts = append(parts, fmt.Sprintf(result, i+1))
			}
			fmt.Fprintf(w, "[%s]", strings.Join(parts, ","))
		})
		got, err := c.Wait(context.Background(), 42, question, limit, nil)
		return got.Replies, int(at.Load()), err
	}
	// Until every probe answers, through passing errors.
	if got, at, err := run(5*time.Second, step{200, 1, 0}, step{429, 0, 0}, step{503, 0, 0}, step{200, 2, 1}, step{0, 0, 0}, step{200, 2, 2}); err != nil || len(got) != 2 || at < 6 {
		t.Errorf("%d replies at step %d, %v", len(got), at, err)
	}
	if got, _, err := run(5*time.Second, step{200, 4, 1}); err != nil || len(got) != 1 {
		t.Errorf("ended: %d, %v", len(got), err)
	}
	if _, _, err := run(5*time.Second, step{200, 5, 0}); err == nil {
		t.Error("a measurement that ended without results was accepted")
	}
	if got, _, err := run(40*time.Millisecond, step{200, 2, 1}); err != nil || len(got) != 1 {
		t.Errorf("out of time: %d, %v", len(got), err)
	}
	if _, _, err := run(40*time.Millisecond, step{200, 2, 0}); err == nil {
		t.Error("no results in time was accepted")
	}
	if got, _, err := run(60*time.Millisecond, step{200, 2, 1}, step{0, 0, 0}); err != nil || len(got) != 1 {
		t.Errorf("connection lost for good: %d, %v", len(got), err)
	}
	if _, at, err := run(5*time.Second, step{404, 0, 0}, step{200, 4, 1}); err == nil || at != 1 {
		t.Errorf("404 was repeated: %d, %v", at, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/results/") {
			io.WriteString(w, "[]")
			return
		}
		io.WriteString(w, describe("www.example.test.", 2, 2))
	})
	c.Poll = time.Minute
	time.AfterFunc(30*time.Millisecond, cancel)
	if _, err := c.Wait(ctx, 42, question, time.Hour, nil); err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Errorf("%v", err)
	}
}
