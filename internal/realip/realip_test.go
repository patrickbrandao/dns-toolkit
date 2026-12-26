package realip

import (
	"net/http"
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	for _, c := range []struct{ env, peer, xff, xri, ip, source, conn string }{
		{"", "45.80.10.20:1", "6.6.6.6", "6.6.6.6", "45.80.10.20", TCP, "45.80.10.20"},
		{"", "172.18.0.5:1", "45.80.10.20", "", "45.80.10.20", Forwarded, "172.18.0.5"},
		{"", "172.18.0.5:1", "6.6.6.6, 45.80.10.20", "", "45.80.10.20", Forwarded, "172.18.0.5"},
		{"", "10.0.0.3:1", "", "45.80.10.20", "45.80.10.20", RealIP, "10.0.0.3"},
		{"", "192.168.1.10:1", "unknown", "45.80.10.20", "45.80.10.20", RealIP, "192.168.1.10"},
		{"", "172.18.0.5:1", "", "", "172.18.0.5", TCP, "172.18.0.5"},
		{"", "172.18.0.5:1", "2804:14c::5", "", "2804:14c::5", Forwarded, "172.18.0.5"},
		{"", "[::ffff:172.18.0.5]:1", "45.80.10.20:4711", "", "45.80.10.20", Forwarded, "172.18.0.5"},
		{"", "100.64.0.7:1", "45.80.10.20", "", "45.80.10.20", Forwarded, "100.64.0.7"},
		{"", "127.0.0.1:1", "45.80.10.20", "", "45.80.10.20", Forwarded, "127.0.0.1"},
		{"", "172.18.0.5:1", "45.80.10.20, 10.0.0.9", "", "45.80.10.20", Forwarded, "172.18.0.5"},
		{"", "172.18.0.5:1", "10.0.0.9", "", "10.0.0.9", Forwarded, "172.18.0.5"},
		{"", "[fd00::2]:1", "45.80.10.20", "", "45.80.10.20", Forwarded, "fd00::2"},
		{"", "[2804:14c::9]:1", "6.6.6.6", "", "2804:14c::9", TCP, "2804:14c::9"},
		{"172.30.0.2/32", "172.30.0.2:1", "45.80.10.20", "", "45.80.10.20", Forwarded, "172.30.0.2"},
		{"172.30.0.2/32", "172.18.0.5:1", "45.80.10.20", "45.80.10.20", "172.18.0.5", TCP, "172.18.0.5"},
		{"172.30.0.2/32", "172.30.0.2:1", "45.80.10.20, 10.0.0.9", "", "10.0.0.9", Forwarded, "172.30.0.2"},
		{"172.30.0.2/32", "100.64.0.7:1", "6.6.6.6", "", "100.64.0.7", TCP, "100.64.0.7"},
		{"172.30.0.2/32", "172.30.0.7:1", "45.80.10.20", "45.80.10.20", "172.30.0.7", TCP, "172.30.0.7"},
		// Long lists: only the end counts.
		{"", "10.0.0.1:1", strings.Repeat("6.6.6.6,", 1000) + "45.80.10.20", "", "45.80.10.20", Forwarded, "10.0.0.1"},
		{"", "10.0.0.1:1", strings.Repeat("10.0.0.2,", 40) + "10.0.0.3", "", "10.0.0.2", Forwarded, "10.0.0.1"},
	} {
		p, err := Load(c.env)
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{RemoteAddr: c.peer, Header: http.Header{}}
		if c.xff != "" {
			for _, v := range strings.SplitN(c.xff, ", ", 2) { // the field may be repeated
				r.Header.Add("X-Forwarded-For", v)
			}
		}
		if c.xri != "" {
			r.Header.Set("X-Real-IP", c.xri)
		}
		got := p.Resolve(r)
		if got.IP != c.ip || got.Source != c.source || got.Peer != c.conn {
			t.Errorf("%+v: %+v", c, got)
		}
		if silent := c.source == TCP && c.xff == "" && c.xri == ""; got.Silent != silent {
			t.Errorf("%+v: silent is %v", c, got.Silent)
		}
	}
}

func TestLoad(t *testing.T) {
	for env, want := range map[string]int{"": 19, "   ": 19, "172.30.0.2": 1, "172.30.0.2/32, fd00:1::10": 2} {
		p, err := Load(env)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.List) != want || (p.Mode == "default") != (want == 19) {
			t.Errorf("%q: %+v", env, p)
		}
	}
	for env, word := range map[string]string{"172.30.0.2/32, abc": `"abc"`, "10.0.0.0/33": `"10.0.0.0/33"`, "10.0.0.1,": `""`} {
		if _, err := Load(env); err == nil || !strings.Contains(err.Error(), word) {
			t.Errorf("%q: %v", env, err)
		}
	}
}
