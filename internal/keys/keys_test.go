package keys

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/report/reporttest"
	"dnstoolkit/internal/validate"
)

func lab() Asker {
	return Authoritative(&iterate.Walker{Exchange: mockdns.LabExchange(),
		Roots: []iterate.Server{{Name: "root", Addr: netip.MustParseAddr(mockdns.LabRoot)}}})
}

func summary(r *report.Report) string {
	var out []string
	for _, x := range r.Results {
		out = append(out, x.ID+"="+string(x.Status))
	}
	return strings.Join(out, " ")
}

func TestLab(t *testing.T) {
	anchors, err := validate.ParseAnchors(mockdns.LabAnchor())
	if err != nil {
		t.Fatal(err)
	}
	internet := validate.RootAnchor()
	for _, tc := range []struct {
		zone   string
		anchor *validate.Anchor
		want   []string
	}{
		{"good.test", nil, []string{"keys.present=PASS", "keys.consistent=PASS", "keys.signed=PASS", "ds.present=PASS", "ds.match=PASS", "cds.state=INFO"}},
		{"plain.test", nil, []string{"keys.present=INFO"}},
		{"badds.test", nil, []string{"ds.match=WARN", "ds.match=FAIL"}},
		{"expired.test", nil, []string{"keys.signed=FAIL", "ds.match=FAIL"}},
		{".", &anchors[0], []string{"anchor.match=PASS", "anchor.new=PASS", "anchor.stale=PASS"}},
		{".", &internet, []string{"anchor.match=FAIL", "anchor.new=WARN", "anchor.stale=INFO"}},
	} {
		r, out := runChecked(t, Config{Zone: tc.zone, Ask: lab(), Anchor: tc.anchor})
		for _, w := range tc.want {
			if !strings.Contains(summary(r), w) {
				t.Errorf("%s: no %s in %s", tc.zone, w, summary(r))
			}
		}
		if tc.zone == "good.test" && (len(out.Keys) != 1 || !out.Keys[0].InParent || !out.Keys[0].Signs || r.ExitCode(true) != 0) {
			t.Errorf("good: %+v", out)
		}
		if r.ExitCode(false) != 0 {
			t.Errorf("%s: a DNSSEC finding changed the default exit code", tc.zone)
		}
	}
	r, _ := runChecked(t, Config{Zone: "x.test", Ask: func(string, string, uint16) ([]Reply, error) { return nil, errors.New("nobody") }})
	if r.Inconclusive == "" {
		t.Error("no answer must be inconclusive")
	}
}

// zone answers for x.test and its parent from two servers.
func zone(t *testing.T, key *dnssec.Signer, extra, second string, ds string) Asker {
	t.Helper()
	make := func(more string) *mockdns.Authority {
		a, err := mockdns.NewAuthority(
			mockdns.Zone{Name: "x.test", Signer: key, Records: "@ SOA ns.x.test h.x.test 1 2 1 9 1\n@ NS ns.x.test\nns.x.test A 192.0.2.1\n" + more},
			mockdns.Zone{Name: "test", Records: "@ SOA ns.test h.test 1 2 1 9 1\n@ NS ns.test\nx.test NS ns.x.test\n" + ds})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	servers := []*mockdns.Authority{make(extra), make(second)}
	return func(_, name string, typ uint16) ([]Reply, error) {
		var out []Reply
		for i, a := range servers {
			m, _, err := a.Exchange(client.QuerySpec{Name: name, Type: typ, EDNS: true, DO: true})
			out = append(out, Reply{Server: string(rune('a' + i)), Msg: m, Err: err})
		}
		return out, nil
	}
}

func TestCDS(t *testing.T) {
	now := time.Now()
	key := dnssec.NewSigner("a", now.Add(-time.Hour), now.Add(time.Hour))
	next := dnssec.NewSigner("b", now, now)
	have := DS("x.test", key.Key, 2)[0]
	other := DS("x.test", next.Key, 2)[0]
	pub := func(k dnssec.Key) string { return dnsmsg.RDATAText(dnsmsg.TypeDNSKEY, k.Raw) }
	for name, tc := range map[string]struct{ extra, second, want string }{
		"in sync":       {"@ CDS " + have + "\n@ CDNSKEY " + pub(key.Key), "", "cds.valid=PASS cds.state=PASS"},
		"rollover":      {"@ DNSKEY " + pub(next.Key) + "\n@ CDS " + other, "", "cds.valid=PASS cds.state=WARN"},
		"unknown key":   {"@ CDS " + other, "", "cds.valid=FAIL"},
		"disagreement":  {"@ CDS " + have + "\n@ CDNSKEY " + pub(next.Key), "", "cds.valid=FAIL"},
		"removal":       {"@ CDS 0 0 0 00", "", "cds.state=WARN"},
		"other servers": {"@ CDS " + have, "@ CDS 0 0 0 00", "cds.consistent=FAIL"},
	} {
		if tc.second == "" {
			tc.second = tc.extra
		}
		r, _ := runChecked(t, Config{Zone: "x.test", Ask: zone(t, key, tc.extra, tc.second, "x.test DS "+have)})
		if !strings.Contains(summary(r), tc.want) {
			t.Errorf("%s: %s, want %s", name, summary(r), tc.want)
		}
		if name == "in sync" && r.Find("cds.signed").Status != report.StatusPass {
			t.Errorf("%s: %+v", name, r.Find("cds.signed"))
		}
	}
}

func TestFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, seed string, flags byte, dates string) {
		k := dnssec.NewSigner(seed, time.Time{}, time.Time{}).Key
		raw := append([]byte{1, flags}, k.Raw[2:]...)
		text := "; This is a key, for x.test.\n"
		for _, d := range strings.Fields(dates) {
			n, v, _ := strings.Cut(d, "=")
			text += "; " + n + ": " + v + "000000 (some day)\n"
		}
		text += "x.test. IN DNSKEY " + dnsmsg.RDATAText(dnsmsg.TypeDNSKEY, raw) + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("Kx.test.+015+1.key", "ksk", 1, "Publish=20260101 Activate=20260101")
	write("Kx.test.+015+2.key", "z1", 0, "Publish=20260101 Activate=20260101 Inactive=20260301 Delete=20260401")
	write("Kx.test.+015+3.key", "z2", 0, "Publish=20260301 Activate=20260302 Inactive=20260601")
	write("ignored.key", "z3", 0, "")
	files, err := ReadDir(dir, "x.test")
	if err != nil || len(files) != 3 {
		t.Fatalf("%d files, %v", len(files), err)
	}
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		i    int
		at   time.Time
		want string
	}{{1, now, "active"}, {1, now.AddDate(0, 1, 1), "retired"}, {1, now.AddDate(0, 3, 0), "deleted"}, {2, now, "future"}, {2, now.AddDate(0, 1, 0), "published"}} {
		if got := files[tc.i].State(tc.at); got != tc.want {
			t.Errorf("file %d at %s: %s, want %s", tc.i, tc.at, got, tc.want)
		}
	}
	r, _ := runChecked(t, Config{Zone: "x.test", Files: files, Period: 90 * 24 * time.Hour, Now: now})
	if got := summary(r); got != "coverage.signing=PASS coverage.signing=FAIL coverage.prepublish=PASS" {
		t.Errorf("%s", got)
	}
	if d := r.Results[1].Detail; d != "no active key from 2026-03-01T00:00:00Z to 2026-03-02T00:00:00Z" {
		t.Errorf("gap: %s", d)
	}
	r, _ = runChecked(t, Config{Zone: "x.test", Files: files, Period: 24 * time.Hour, Now: now})
	if r.ExitCode(true) != 0 {
		t.Errorf("a day: %s", summary(r))
	}
	if _, err := ReadDir(dir, "other.test"); err == nil {
		t.Error("files of another zone were accepted")
	}
}

func TestCheckIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range checks {
		reporttest.Check(t, c.ID, c.Ref)
		if seen[c.ID] {
			t.Errorf("bad check %+v", c)
		}
		seen[c.ID] = true
	}
}

// An algorithm that is not supported here is not a fault of the zone.
func TestUnsupportedAlgorithm(t *testing.T) {
	now := time.Now()
	signer := dnssec.NewSigner("a", now.Add(-time.Hour), now.Add(time.Hour))
	ed448 := append([]byte(nil), signer.Key.Raw...)
	ed448[3] = 16
	// The exponent is 2^32+1.
	rsa := append([]byte{1, 1, 3, 8, 5, 1, 0, 0, 0, 1}, bytes.Repeat([]byte{0xFF}, 256)...)
	for name, raw := range map[string][]byte{"Ed448": ed448, "RSA with a large exponent": rsa} {
		key, _ := dnssec.ParseKey(raw)
		ds := DS("x.test", key, 2)[0]
		ask := zone(t, signer, "@ CDS "+ds, "@ CDS "+ds, "x.test DS "+ds)
		anchor := validate.Anchor{Zone: "x.test", Keys: []dnssec.Key{key}}
		r, _ := runChecked(t, Config{Zone: "x.test", Anchor: &anchor, Ask: func(z, name string, typ uint16) ([]Reply, error) {
			replies, err := ask(z, name, typ)
			for i, r := range replies {
				m := &dnsmsg.Message{Flags: r.Msg.Flags, Questions: r.Msg.Questions, Authorities: nil}
				for _, rr := range r.Msg.Answers {
					if rr.Data, err = r.Msg.Expand(rr); err != nil {
						return nil, err
					}
					switch rr.Type {
					case dnsmsg.TypeDNSKEY:
						rr.Data = raw
					case dnsmsg.TypeRRSIG:
						rr.Data[2], rr.Data[16], rr.Data[17] = key.Algorithm, byte(key.Tag>>8), byte(key.Tag)
					}
					m.Answers = append(m.Answers, rr)
				}
				replies[i].Msg = m
			}
			return replies, err
		}})
		for _, id := range []string{"keys.signed", "ds.match", "cds.signed", "anchor.match"} {
			if res := r.Find(id); res == nil || res.Status != report.StatusSkip {
				t.Errorf("%s: %s: %+v", name, id, res)
			}
		}
		if r.Summary.Fail != 0 || r.Summary.Warn != 0 {
			t.Errorf("%s: %s", name, summary(r))
		}
	}
}

// Nobody can tell whether a digest that is not supported here is good.
func TestUnsupportedDigest(t *testing.T) {
	now := time.Now()
	signer := dnssec.NewSigner("a", now.Add(-time.Hour), now.Add(time.Hour))
	good := DS("x.test", signer.Key, 2)[0]
	other := fmt.Sprintf("%d %d 6 %064d", signer.Key.Tag, signer.Key.Algorithm, 0)
	data := append([]byte{byte(signer.Key.Tag >> 8), byte(signer.Key.Tag), signer.Key.Algorithm, 6}, make([]byte, 32)...)
	r, _ := runChecked(t, Config{Zone: "x.test", Anchor: &validate.Anchor{Zone: "x.test", DS: [][]byte{data}},
		Ask: zone(t, signer, "@ CDS "+good, "@ CDS "+good, "x.test DS "+other)})
	for _, id := range []string{"cds.signed", "anchor.match"} {
		if res := r.Find(id); res == nil || res.Status != report.StatusSkip {
			t.Errorf("%s: %+v", id, res)
		}
	}
	if r.Summary.Fail != 0 {
		t.Errorf("%s", summary(r))
	}
}

// SHA-1 is not followed beside a better digest.
func TestSHA1BesideSHA256(t *testing.T) {
	now := time.Now()
	key := dnssec.NewSigner("a", now.Add(-time.Hour), now.Add(time.Hour))
	bad := DS("y.test", key.Key, 2)[0]
	r, _ := runChecked(t, Config{Zone: "x.test", Ask: zone(t, key, "", "", "x.test DS "+DS("x.test", key.Key, 1)[0]+"\nx.test DS "+bad)})
	if !strings.Contains(summary(r), "ds.match=FAIL") {
		t.Errorf("%s", summary(r))
	}
}

// A resolver answers about any name, also those that are not zones.
func TestNamesThatAreNotZones(t *testing.T) {
	ask := zone(t, nil, "www.x.test A 192.0.2.1", "www.x.test A 192.0.2.1", "")
	for name, want := range map[string]string{"none.x.test": "does not exist", "www.x.test": "zone x.test.", "x.test": ""} {
		r, _ := runChecked(t, Config{Zone: name, Ask: ask})
		if (want == "") != (r.Inconclusive == "") || !strings.Contains(r.Inconclusive, want) {
			t.Errorf("%s: %q, %s", name, r.Inconclusive, summary(r))
		}
	}
}

func TestDigests(t *testing.T) {
	now := time.Now()
	key := dnssec.NewSigner("a", now.Add(-time.Hour), now.Add(time.Hour))
	for _, tc := range []struct {
		digests          []uint8
		shown, forParent int
	}{{nil, 2, 1}, {[]uint8{4}, 1, 1}, {[]uint8{1, 2, 4}, 3, 3}} {
		r, out := runChecked(t, Config{Zone: "x.test", Ask: zone(t, key, "", "", ""), Digests: tc.digests})
		if n := strings.Count(r.Find("ds.present").Detail, " 15 "); len(out.Keys[0].DS) != tc.shown || n != tc.forParent {
			t.Errorf("%v: %d shown, %d for the parent", tc.digests, len(out.Keys[0].DS), n)
		}
	}
}

// runChecked is Run, and checks the level of every result.
func runChecked(t *testing.T, cfg Config) (*report.Report, Outcome) {
	t.Helper()
	r, out := Run(cfg)
	reporttest.Results(t, r.Results)
	return r, out
}

// Wherever the time ends, nothing else is asked, and what is missing is not a fault.
func TestLimit(t *testing.T) {
	for late := 0; ; late++ {
		limit, ex := iterate.NewLimit(time.Hour), mockdns.LabExchange()
		var mu sync.Mutex
		asked, keys := 0, 0
		exchange := func(addr netip.Addr, transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
			mu.Lock()
			defer mu.Unlock()
			if limit.Over() { // it was on its way
				return nil, 0, iterate.ErrDeadline
			}
			if spec.Type == dnsmsg.TypeDNSKEY {
				keys++
			}
			if asked++; asked == late {
				defer limit.End()
			}
			return ex(addr, transport, spec)
		}
		if late == 0 {
			limit.End()
		}
		r, _ := runChecked(t, Config{Zone: "good.test", Limit: limit, Ask: Authoritative(&iterate.Walker{Exchange: limit.Exchanger(exchange),
			Roots: []iterate.Server{{Name: "root", Addr: netip.MustParseAddr(mockdns.LabRoot)}}})})
		if r.Summary.Fail+r.Summary.Warn != 0 {
			t.Errorf("late=%d: %s", late, summary(r))
		}
		if (keys == 0) != (r.Inconclusive != "") || (keys == 0) != (r.Find("keys.present").Status == report.StatusSkip) {
			t.Errorf("late=%d, %d answers with keys: %q, %s", late, keys, r.Inconclusive, summary(r))
		}
		if same := r.Find("keys.consistent"); keys == 1 && (same.Status != report.StatusSkip || !strings.HasPrefix(same.Detail, "1 of 2 servers not asked")) {
			t.Errorf("late=%d, one server of two: %+v", late, same)
		}
		if asked < late { // it ended before
			if late < 8 || r.Find("cds.state").Status != report.StatusInfo {
				t.Errorf("in time: %d questions, %s", asked, summary(r))
			}
			return
		}
	}
}

// TestRootRevocation rehearses 11 January 2027, when the root of the Internet revokes the
// key 20326 and goes on with 38696.
func TestRootRevocation(t *testing.T) {
	ask := Authoritative(&iterate.Walker{Exchange: mockdns.Exchange(mockdns.LabRollover()),
		Roots: []iterate.Server{{Name: "root", Addr: netip.MustParseAddr(mockdns.LabRoot)}}})
	for name, tc := range map[string]struct {
		anchor, want, detail string
	}{
		"both, as built in": {mockdns.LabAnchor() + "\n" + mockdns.LabNewAnchor(), "anchor.match=PASS anchor.new=PASS anchor.stale=INFO", "the zone revoked"},
		"only the new":      {mockdns.LabNewAnchor(), "anchor.match=PASS anchor.new=PASS anchor.stale=PASS", ""},
		"only the old":      {mockdns.LabAnchor(), "anchor.match=FAIL anchor.new=WARN anchor.stale=INFO", "the zone revoked"},
	} {
		anchors, err := validate.ParseAnchors(tc.anchor)
		if err != nil {
			t.Fatal(err)
		}
		r, out := runChecked(t, Config{Zone: ".", Ask: ask, Anchor: &anchors[0]})
		if !strings.Contains(summary(r), "keys.signed=PASS") || !strings.Contains(summary(r), "keys.revoked=INFO") || !strings.HasSuffix(summary(r), tc.want) {
			t.Errorf("%s: %s", name, summary(r))
		}
		if x := r.Find("anchor.stale"); !strings.Contains(x.Detail, tc.detail) || strings.Contains(x.Detail, "does not publish") {
			t.Errorf("%s: %s", name, x.Detail)
		}
		if len(out.Keys) != 3 || r.ExitCode(false) != 0 {
			t.Errorf("%s: %+v", name, out.Keys)
		}
	}
}

// The real keys of the root, of 26 December 2026.
func TestRootKeysAndAnchor(t *testing.T) {
	anchor := validate.RootAnchor()
	key := func(flags, public string) dnssec.Key {
		raw, err := dnsmsg.ParseRDATA(dnsmsg.TypeDNSKEY, dnsmsg.Tokens(flags, "3", "8", public), ".")
		if err != nil {
			t.Fatal(err)
		}
		k, err := dnssec.ParseKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	old, revoked, now := key("257", ksk2017), key("385", ksk2017), key("257", ksk2024)
	if old.Tag != 20326 || revoked.Tag != 20454 || now.Tag != 38696 {
		t.Errorf("tags %d, %d and %d", old.Tag, revoked.Tag, now.Tag)
	}
	if !anchor.Matches(old) || !anchor.Matches(now) || anchor.Matches(revoked) {
		t.Error("the anchor must match both keys, and not the revoked one")
	}
}

const (
	ksk2017 = "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU="
	ksk2024 = "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc="
)
