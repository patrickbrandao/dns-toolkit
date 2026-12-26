package dnspropagation

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dnstoolkit/internal/atlas"
)

const atlasSecret = "11111111-2222-3333-4444-555555555555"

// fakeAtlas answers as RIPE Atlas does: one probe with the new address and, if stale,
// another with the old one.
func fakeAtlas(t *testing.T, stale bool) *atomic.Int32 {
	t.Helper()
	var created atomic.Int32
	abuf := func(last byte) string {
		return base64.StdEncoding.EncodeToString([]byte("\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x03www\x07example\x04test\x00\x00\x01\x00\x01" +
			"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\x00\x02" + string([]byte{last})))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST":
			created.Add(1)
			w.WriteHeader(201)
			io.WriteString(w, `{"measurements":[42]}`)
		case strings.HasPrefix(r.URL.Path, "/probes/"):
			io.WriteString(w, `{"results":[{"id":7,"country_code":"BR","asn_v4":64500}]}`)
		case strings.HasSuffix(r.URL.Path, "/results/"):
			second := byte(20)
			if stale {
				second = 99
			}
			fmt.Fprintf(w, `[{"prb_id":7,"dst_addr":"192.0.2.1","result":{"rt":1,"abuf":"%s"}},{"prb_id":8,"dst_addr":"192.0.2.2","result":{"rt":1,"abuf":"%s"}}]`, abuf(20), abuf(second))
		default:
			io.WriteString(w, `{"id":42,"type":"dns","query_argument":"www.example.test.","query_type":"A","query_class":"IN","use_probe_resolver":true,"is_oneoff":true,`+
				`"is_public":true,"start_time":1700000000,"probes_scheduled":2,"is_all_scheduled":true,"status":{"id":4,"name":"Stopped"}}`)
		}
	}))
	atlasBase, atlasPoll = srv.URL, 5*time.Millisecond
	t.Cleanup(func() { srv.Close(); atlasBase, atlasPoll = "", 0 })
	return &created
}

func TestAtlas(t *testing.T) {
	ctx := context.Background()
	t.Setenv(atlas.KeyVariable, atlasSecret)
	created := fakeAtlas(t, false)
	args := []string{"-atlas", "3", "-atlas-from", "BR", "-expect", "192.0.2.20", "www.example.test"}

	// Nothing leaves before the user accepts the cost and the exposure.
	code, _, errOut := exec(ctx, args...)
	if code != 2 || created.Load() != 0 || !strings.Contains(errOut, "about 60 credits") || !strings.Contains(errOut, "third parties") ||
		!strings.Contains(errOut, "will be public") || !strings.Contains(errOut, "over 1232 bytes") || !strings.Contains(errOut, "-yes") {
		t.Errorf("exit %d, %d created\n%s", code, created.Load(), errOut)
	}
	code, out, errOut := exec(ctx, append([]string{"-yes"}, args...)...)
	if code != 0 || created.Load() != 1 || !strings.Contains(out, "probe 7 BR AS64500") || !strings.Contains(out, "2 of 2 resolver(s)") ||
		!strings.Contains(out, "measurement 42") || strings.Contains(out+errOut, "1111") {
		t.Errorf("exit %d, %d created\n%s%s", code, created.Load(), out, errOut)
	}
	code, out, errOut = exec(ctx, append([]string{"-yes", "-json", "-atlas-private"}, args...)...)
	var doc struct {
		Complete bool
		Atlas    atlasInfo
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != 0 || !doc.Complete || doc.Atlas.ID != 42 || !doc.Atlas.Created || doc.Atlas.Public ||
		doc.Atlas.Credits != 60 || doc.Atlas.Replied != 2 || !strings.Contains(errOut, "will not be public") || strings.Contains(out+errOut, "1111") {
		t.Errorf("exit %d, %v\n%s%s", code, err, out, errOut)
	}

	t.Setenv(atlas.KeyVariable, "")
	before := created.Load()
	if code, _, errOut = exec(ctx, append([]string{"-yes"}, args...)...); code != 2 || !strings.Contains(errOut, "API key") {
		t.Errorf("without a key: exit %d\n%s", code, errOut)
	}
	// Reading a public one needs neither.
	code, out, errOut = exec(ctx, "-atlas-id", "42", "-expect", "192.0.2.20", "www.example.test")
	if code != 0 || !strings.Contains(out, "started at 2023-11-14T22:13:20Z") {
		t.Errorf("read: exit %d\n%s%s", code, out, errOut)
	}
	if code, _, errOut = exec(ctx, "-atlas-id", "42", "-expect", "192.0.2.20", "other.test"); code != 1 || !strings.Contains(errOut, "is about www.example.test") {
		t.Errorf("another name: exit %d\n%s", code, errOut)
	}
	if created.Load() != before {
		t.Error("a measurement was created")
	}

	// Some of the probes, and then the service goes away for good.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/results/"):
			io.WriteString(w, `[{"prb_id":7,"dst_addr":"192.0.2.1","error":{"timeout":5000}}]`)
		default:
			io.WriteString(w, `{"id":42,"type":"dns","query_argument":"www.example.test.","query_type":"A","query_class":"IN","use_probe_resolver":true,"is_oneoff":true,`+
				`"probes_scheduled":9,"is_all_scheduled":true,"status":{"id":2,"name":"Ongoing"}}`)
		}
	}))
	defer srv.Close()
	atlasBase = srv.URL
	if code, out, _ = exec(ctx, "-atlas-id", "42", "-atlas-wait", "50ms", "-expect", "192.0.2.20", "www.example.test"); code != 1 || !strings.Contains(out, "Only 1 of 9 probes sent results so far") {
		t.Errorf("partial: exit %d\n%s", code, out)
	}

	fakeAtlas(t, true)
	if code, out, _ = exec(ctx, "-atlas-id", "42", "-expect", "192.0.2.20", "www.example.test"); code != 1 || !strings.Contains(out, "1 of 2") {
		t.Errorf("stale: exit %d\n%s", code, out)
	}
}

func TestAtlasUsageErrors(t *testing.T) {
	t.Setenv(atlas.KeyVariable, atlasSecret)
	created := fakeAtlas(t, false)
	for _, args := range [][]string{
		{"-atlas", "0"}, {"-atlas", "51"}, {"-atlas", "5", "-atlas-id", "42"}, {"-atlas-id", "0"}, {"-atlas-from", "BR"}, {"-yes"}, {"-atlas-private"},
		{"-atlas", "5", "-atlas-from", "nowhere"}, {"-atlas", "5", "-wait", "5m"}, {"-atlas", "5", "-resolvers", "192.0.2.1"}, {"-atlas", "5", "-interval", "10s"},
		{"-atlas", "5", "-atlas-wait", "0s"}, {"-atlas", "5", "-atlas-wait", "16m"}, {"-atlas-wait", "1m"}, {"-atlas-key-file", "x"},
		{"-atlas", "5", "-atlas-key-file", "/nonexistent"}, {"-atlas-id", "42", "-yes"},
	} {
		if len(args) < 2 || args[0] == "-atlas" {
			args = append([]string{"-yes"}, args...)
		}
		code, _, errOut := exec(context.Background(), append(args, "-expect", "192.0.2.20", "www.example.test")...)
		if code != 2 || strings.Contains(errOut, "1111") {
			t.Errorf("%v: exit %d\n%s", args, code, errOut)
		}
	}
	if created.Load() != 0 {
		t.Error("a measurement was created")
	}
}
