// Package update builds dynamic updates (RFC 2136) and tests how a server
// handles them.
package update

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/query"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/tsig"
	"dnstoolkit/internal/version"
	"dnstoolkit/internal/zonefile"
)

// Message is one update, applied by the server as a whole or not at all.
type Message struct {
	Zone     string
	Requires []dnsmsg.RR // prerequisites
	Changes  []dnsmsg.RR
}

// Empty reports whether there is nothing to send.
func (m *Message) Empty() bool { return len(m.Requires)+len(m.Changes) == 0 }

func (m *Message) inside(name string) (string, error) {
	name, err := dnsmsg.AbsoluteName(name, ".")
	if err != nil {
		return "", err
	}
	if !dnsmsg.SubdomainOf(name, m.Zone) {
		return "", fmt.Errorf("%s is not inside the zone %s; write the whole name", name, m.Zone)
	}
	return name, nil
}

// errComment refuses what a zone file would take as a comment: the rest of the
// record would be lost without a word.
var errComment = errors.New(`a ";" outside quotes starts a comment; write the data between quotes, or \; for the character`)

// hasComment reports whether s has a ";" outside quotes and not escaped.
func hasComment(s string) bool {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++ // the next character is not special
		case '"':
			quoted = !quoted
		case ';':
			if !quoted {
				return true
			}
		}
	}
	return false
}

// Add adds "name [ttl] TYPE data" to the changes.
func (m *Message) Add(text string, ttl uint32) error {
	if hasComment(text) {
		return fmt.Errorf("add %q: %w", text, errComment)
	}
	rr, err := zonefile.ParseRecord(text, ".", ttl)
	if err != nil {
		return fmt.Errorf("add %q: %w", text, err)
	}
	if _, err := m.inside(rr.Name); err != nil {
		return fmt.Errorf("add %q: %w", text, err)
	}
	m.Changes = append(m.Changes, rr)
	return nil
}

// target reads "name [TYPE [data]]".
func (m *Message) target(text string) (name string, typ uint16, data []byte, err error) {
	if hasComment(text) {
		return "", 0, nil, errComment
	}
	f := strings.Fields(text)
	if len(f) == 0 {
		return "", 0, nil, errors.New("missing name")
	}
	if name, err = m.inside(f[0]); err != nil {
		return "", 0, nil, err
	}
	if len(f) == 1 {
		return name, dnsmsg.TypeANY, nil, nil
	}
	typ, ok := dnsmsg.TypeByName(strings.ToUpper(f[1]))
	if !ok {
		return "", 0, nil, fmt.Errorf("unknown type %q", f[1])
	}
	if len(f) > 2 {
		rr, err := zonefile.ParseRecord(text, ".", 0)
		return name, typ, rr.Data, err
	}
	return name, typ, nil, nil
}

// Delete removes a record, the records of a type, or everything at a name:
// "name [TYPE [data]]".
func (m *Message) Delete(text string) error {
	name, typ, data, err := m.target(text)
	if err != nil {
		return fmt.Errorf("delete %q: %w", text, err)
	}
	rr := dnsmsg.RR{Name: name, Type: typ, Class: dnsmsg.ClassANY}
	if data != nil {
		rr.Class, rr.Data = dnsmsg.ClassNONE, data
	}
	m.Changes = append(m.Changes, rr)
	return nil
}

// Require adds a prerequisite: "name [TYPE [data]]" must exist or, with "!" in
// front and without data, must not.
func (m *Message) Require(text string) error {
	body := strings.TrimPrefix(text, "!")
	name, typ, data, err := m.target(body)
	absent := body != text
	if err == nil && absent && data != nil {
		err = errors.New("the absence of a single value cannot be required (RFC 2136 section 2.4)")
	}
	if err != nil {
		return fmt.Errorf("require %q: %w", text, err)
	}
	rr := dnsmsg.RR{Name: name, Type: typ, Class: dnsmsg.ClassANY}
	switch {
	case absent:
		rr.Class = dnsmsg.ClassNONE
	case data != nil:
		rr.Class, rr.Data = dnsmsg.ClassIN, data
	}
	m.Requires = append(m.Requires, rr)
	return nil
}

// cut splits s at its first blank and leaves the rest as it is: data between
// quotes may have blanks of its own.
func cut(s string) (word, rest string) {
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, ""
	}
	return s[:i], strings.TrimSpace(s[i:])
}

// bare drops the TTL and the class after the name. nsupdate allows them where
// they make no difference.
func bare(s string) string {
	name, rest := cut(s)
	for rest != "" {
		w, after := cut(rest)
		_, terr := dnsmsg.ParsePeriod(w)
		if _, isClass := dnsmsg.ClassByName(strings.ToUpper(w)); !isClass && terr != nil {
			break
		}
		rest = after
	}
	return strings.TrimSpace(name + " " + rest)
}

// Script reads the commands of nsupdate that describe updates: prereq, update
// (or just add and delete), ttl and send, which starts another message. An
// empty line is the same as send.
func Script(zone string, lines []string, ttl uint32) ([]*Message, error) {
	cur := &Message{Zone: zone}
	var out []*Message
	flush := func() {
		if !cur.Empty() {
			out = append(out, cur)
		}
		cur = &Message{Zone: zone}
	}
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			flush()
			continue
		}
		if line[0] == ';' || line[0] == '#' {
			continue
		}
		word := func() string {
			w, rest := cut(line)
			line = rest
			return strings.ToLower(w)
		}
		cmd := word()
		if cmd == "update" {
			cmd = word()
		}
		var err error
		switch cmd {
		case "add":
			err = cur.Add(line, ttl)
		case "delete", "del":
			err = cur.Delete(bare(line))
		case "prereq":
			kind := word()
			what := bare(line)
			_, rest := cut(what) // the type and the data
			switch kind {
			case "yxdomain", "nxdomain":
				if rest != "" {
					err = fmt.Errorf("prereq %s takes only a name; for one type use %srrset", kind, kind[:2])
				}
			case "yxrrset", "nxrrset":
				if rest == "" {
					err = fmt.Errorf("prereq %s needs a name and a type; for the whole name use %sdomain", kind, kind[:2])
				}
			default:
				err = fmt.Errorf("unknown prerequisite %q", kind)
			}
			if err == nil {
				if kind[0] == 'n' {
					what = "!" + what
				}
				err = cur.Require(what)
			}
		case "ttl":
			ttl, err = dnsmsg.ParsePeriod(line)
		case "send":
			flush()
		case "server", "zone", "key", "local", "class", "gsstsig", "realm":
			err = fmt.Errorf("%q does not go in the file; use the command line", cmd)
		default:
			err = fmt.Errorf("unknown command %q", cmd)
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
	}
	flush()
	return out, nil
}

// Pack builds the update message.
func (m *Message) Pack(key *tsig.Key) (raw, mac []byte, err error) {
	msg := &dnsmsg.Message{
		ID: query.NewID(), Flags: dnsmsg.OpcodeUpdate << 11,
		Questions: []dnsmsg.Question{{Name: m.Zone, Type: dnsmsg.TypeSOA, Class: dnsmsg.ClassIN}},
		Answers:   m.Requires, Authorities: m.Changes,
	}
	if raw, err = msg.Pack(); err == nil && key != nil {
		raw, mac = key.Sign(raw, nil, time.Now())
	}
	return raw, mac, err
}

// Send sends the update and returns the RCODE. UDP is not repeated: the server
// may have applied an update whose answer was lost.
func Send(srv answer.Server, m *Message, key *tsig.Key) (rcode string, lat time.Duration, err error) {
	raw, mac, err := m.Pack(key)
	if err != nil {
		return "", 0, err
	}
	if srv.Transport == "udp" && len(raw) > 512 {
		srv.Transport = "tcp"
	}
	r, err := query.Send(srv, raw, query.Options{Tries: 1, Key: key, QueryMAC: mac})
	if err != nil {
		return "", r.Latency, err
	}
	if r.Msg.Opcode() != dnsmsg.OpcodeUpdate {
		return "", r.Latency, fmt.Errorf("the answer has the opcode %s", query.OpcodeName(r.Msg.Opcode()))
	}
	rcode = r.Msg.ExtendedRcodeName()
	if r.TSIG != nil && !(rcode != "NOERROR" && r.TSIG == tsig.ErrUnsigned) {
		return rcode, r.Latency, r.TSIG
	}
	return rcode, r.Latency, nil
}

type check struct {
	id, title string
	required  bool
	ref       report.Ref
}

const group = "Dynamic update"

var (
	chkAccepted = check{"update.accepted", "Server accepts updates from here", true, report.None("RFC 2136 §3.3")}
	chkAdd      = check{"update.add", "Record added", true, report.None("RFC 2136 §3.4.2.2")}
	chkVisible  = check{"update.visible", "Added record is served", true, report.None("RFC 2136 §3.5")}
	chkRequire  = check{"update.prerequisite", "Unmet prerequisite stops the update", false, report.None("RFC 2136 §3.2")}
	chkDelete   = check{"update.delete", "Record removed", true, report.None("RFC 2136 §3.4.2.3")}
	chkGone     = check{"update.gone", "Removed record is no longer served", true, report.None("RFC 2136 §3.5")}
	chkUnsigned = check{"update.unsigned", "Updates without the key are refused", false, report.Must("RFC 3007 §3")}
	checks      = []check{chkAccepted, chkAdd, chkVisible, chkRequire, chkDelete, chkGone, chkUnsigned}
)

// Test checks whether srv accepts updates of zone. Without write it only sends
// updates that change nothing; with it, a TXT record with a random name is
// added, looked up and removed.
func Test(srv answer.Server, zone string, key *tsig.Key, write bool) *report.Report {
	start := time.Now()
	r := &report.Report{Server: srv.String(), Names: []string{zone}, StartedAt: start, Mode: srv.Transport, ToolVersion: version.Version,
		Labels: report.Labels{Title: "DNS UPDATE REPORT", Refs: "RFC 2136 · 3007 · 8945", Pass: "OK", Core: "OK, with remarks", Fail: "FAILED"}}
	add := func(c check, st report.Status, detail string, lat time.Duration) {
		r.Add(report.Result{ID: c.id, Group: group, Check: c.title, Status: st, Required: c.required, Detail: detail, RFC: c.ref.RFC, Level: c.ref.Level,
			Latency: lat, LatencyMS: report.Millis(lat), HasTime: lat > 0})
	}
	// result reports an update that should end with want.
	result := func(c check, m *Message, k *tsig.Key, want string) bool {
		rcode, lat, err := Send(srv, m, k)
		switch {
		case err != nil:
			add(c, report.StatusFail, client.DescribeErr(err), lat)
		case rcode != want:
			add(c, report.StatusFail, "the server answered "+rcode, lat)
		default:
			add(c, report.StatusPass, rcode, lat)
			return true
		}
		return false
	}
	defer func() { r.Duration = time.Since(start); r.Compute() }()

	var random [6]byte
	_, _ = rand.Read(random[:])
	// The data is random too, to tell the record from what a wildcard answers.
	id := hex.EncodeToString(random[:])
	name := "_dns-update-test-" + id
	if zone != "." {
		name += "." + zone
	}
	rr := dnsmsg.RR{Name: name, Type: dnsmsg.TypeTXT, Class: dnsmsg.ClassIN, TTL: 1, Data: append([]byte{byte(len(id))}, id...)}
	// Removing a record that does not exist changes nothing either, but it has
	// what a server needs to check who may change which names.
	harmless := &Message{Zone: zone, Changes: []dnsmsg.RR{{Name: name, Type: rr.Type, Class: dnsmsg.ClassNONE, Data: rr.Data}}}
	if key != nil {
		rcode, lat, err := Send(srv, harmless, nil)
		switch {
		case err != nil:
			add(chkUnsigned, report.StatusSkip, client.DescribeErr(err), lat)
		case rcode == "NOERROR":
			add(chkUnsigned, report.StatusWarn, "an update without the key was accepted from this address", lat)
		default:
			add(chkUnsigned, report.StatusPass, rcode, lat)
		}
	}
	if !write {
		rcode, lat, err := Send(srv, harmless, key)
		if err != nil || rcode != "REFUSED" && rcode != "NOTAUTH" {
			result(chkAccepted, harmless, key, "NOERROR")
			return r
		}
		// With BIND's update-policy, a key may change only some names.
		if empty, _, eerr := Send(srv, &Message{Zone: zone}, key); eerr == nil && empty == "NOERROR" {
			add(chkAccepted, report.StatusWarn, "only an update without changes: removing a TXT record at the random name "+name+
				" was answered with "+rcode+", so there may be a policy by name or type", lat)
		} else {
			add(chkAccepted, report.StatusFail, "the server answered "+rcode, lat)
		}
		return r
	}
	if !result(chkAccepted, &Message{Zone: zone}, key, "NOERROR") {
		return r
	}
	lookup := func() (found bool, err error) {
		res, err := query.Do(srv, query.Query{Name: name, Type: dnsmsg.TypeTXT, Key: key}, query.Options{})
		if err != nil {
			return false, err
		}
		if rc := res.Msg.Rcode(); rc != dnsmsg.RcodeNoError && rc != dnsmsg.RcodeNXDomain {
			return false, errors.New("the server answered " + res.Msg.ExtendedRcodeName() + " to the query")
		}
		// A wildcard of the zone answers for this name too, with other data.
		for _, a := range res.Msg.Answers {
			if a.Type == rr.Type && bytes.Equal(a.Data, rr.Data) {
				return true, nil
			}
		}
		return false, nil
	}
	served := func(c check, want bool) {
		found, err := lookup()
		switch {
		case err != nil:
			add(c, report.StatusFail, client.DescribeErr(err), 0)
		case found != want:
			add(c, report.StatusFail, map[bool]string{true: name + " is still there", false: name + " was not found"}[found], 0)
		default:
			add(c, report.StatusPass, name, 0)
		}
	}
	added := result(chkAdd, &Message{Zone: zone, Requires: []dnsmsg.RR{{Name: name, Type: dnsmsg.TypeANY, Class: dnsmsg.ClassNONE}}, Changes: []dnsmsg.RR{rr}}, key, "NOERROR")
	if added {
		served(chkVisible, true)
		// The name exists now, so requiring its absence must stop the removal.
		result(chkRequire, &Message{Zone: zone, Requires: []dnsmsg.RR{{Name: name, Type: dnsmsg.TypeANY, Class: dnsmsg.ClassNONE}},
			Changes: []dnsmsg.RR{{Name: name, Type: dnsmsg.TypeANY, Class: dnsmsg.ClassANY}}}, key, "YXDOMAIN")
	}
	// Clean up even when the answer to the addition was lost.
	remove := &Message{Zone: zone, Changes: []dnsmsg.RR{{Name: name, Type: dnsmsg.TypeANY, Class: dnsmsg.ClassANY}}}
	if !added {
		_, _, _ = Send(srv, remove, key)
		return r
	}
	if result(chkDelete, remove, key, "NOERROR") {
		served(chkGone, false)
	}
	return r
}
