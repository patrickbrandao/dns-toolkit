package mdns

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/query"
)

// Record is a record and who sent it.
type Record struct {
	From netip.Addr
	dnsmsg.RR
	Text string // the data in presentation form
}

// Session collects what the network says.
type Session struct {
	Net       Network
	Wait      time.Duration // for the answers to each question
	Malformed []string
	// Skipped is how many questions Discover left out, above maxQuestions.
	Skipped int

	records []Record
	asked   int
	seen    map[string]bool
}

// Ask sends the questions, each in its message, and returns when the time for
// the answers is over. Every record that came is remembered, whatever it is
// about.
func (s *Session) Ask(qs ...dnsmsg.Question) error {
	if len(qs) == 0 {
		return nil
	}
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	ids := map[uint16]bool{0: true}
	var raws [][]byte
	for _, q := range qs {
		q.Class = dnsmsg.ClassIN
		m := &dnsmsg.Message{ID: query.NewID(), Questions: []dnsmsg.Question{q}}
		raw, err := m.Pack()
		if err != nil {
			return err
		}
		ids[m.ID] = true
		raws = append(raws, raw)
	}
	packets, err := s.Net.Ask(raws, s.Wait)
	if err != nil {
		return err
	}
	for _, p := range packets {
		r, err := dnsmsg.UnpackLimit(p.Data, 65535)
		if err != nil {
			s.Malformed = append(s.Malformed, fmt.Sprintf("%s: %v", p.From, err))
			continue
		}
		if !r.QR() || !ids[r.ID] {
			continue
		}
		for _, section := range [][]dnsmsg.RR{r.Answers, r.Additionals} {
			for _, rr := range section {
				if rr.Type == dnsmsg.TypeOPT {
					continue
				}
				data, err := r.Expand(rr)
				if err != nil {
					s.Malformed = append(s.Malformed, fmt.Sprintf("%s: %s %s: %v", p.From, rr.Name, dnsmsg.TypeName(rr.Type), err))
					continue
				}
				rr.Data = data
				rr.Class &^= 0x8000 // the cache-flush bit (RFC 6762 section 10.2)
				k := p.From.String() + "\x00" + dnsmsg.LowerName(rr.Name) + string(binary.BigEndian.AppendUint16(nil, rr.Type)) + string(data)
				if s.seen[k] || len(s.records) >= 100000 {
					continue
				}
				s.seen[k] = true
				s.records = append(s.records, Record{p.From, rr, dnsmsg.RDATAText(rr.Type, data)})
			}
		}
	}
	return nil
}

// Find returns the records of a name and type; ANY is every type.
func (s *Session) Find(name string, typ uint16) []Record {
	var out []Record
	for _, r := range s.records {
		if dnsmsg.EqualName(r.Name, name) && (r.Type == typ || typ == dnsmsg.TypeANY) {
			out = append(out, r)
		}
	}
	return out
}

// Service is an instance of a service (RFC 6763 section 4.1).
type Service struct {
	Instance  string   `json:"instance"` // as people read it
	Type      string   `json:"type"`
	Name      string   `json:"name"`
	Host      string   `json:"host,omitempty"`
	Port      int      `json:"port,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Text      []string `json:"text,omitempty"`
	From      []string `json:"answered_by"`
	Problem   string   `json:"problem,omitempty"`
}

// ServicesName lists the types of service of a network (RFC 6763 section 9).
const ServicesName = "_services._dns-sd._udp.local"

func targets(rs []Record) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range rs {
		if n, _, err := dnsmsg.DecodeName(r.Data, 0); err == nil && !seen[dnsmsg.LowerName(n)] {
			seen[dnsmsg.LowerName(n)] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// maxQuestions bounds what Discover asks. Without it, one device that announces
// thousands of services would hold the program for an hour.
const maxQuestions = 1000

// batch asks many questions, some at a time so as not to flood the network.
func (s *Session) batch(qs []dnsmsg.Question) error {
	if left := maxQuestions - s.asked; len(qs) > left {
		s.Skipped += len(qs) - left
		qs = qs[:left]
	}
	s.asked += len(qs)
	for len(qs) > 0 {
		n := min(len(qs), 50)
		if err := s.Ask(qs[:n]...); err != nil {
			return err
		}
		qs = qs[n:]
	}
	return nil
}

// Discover lists the services of the given types, or of every type that the
// network announces.
func (s *Session) Discover(types []string) ([]Service, error) {
	if len(types) == 0 {
		if err := s.Ask(dnsmsg.Question{Name: ServicesName, Type: dnsmsg.TypePTR}); err != nil {
			return nil, err
		}
		types = targets(s.Find(ServicesName, dnsmsg.TypePTR))
	}
	var qs []dnsmsg.Question
	for _, t := range types {
		qs = append(qs, dnsmsg.Question{Name: t, Type: dnsmsg.TypePTR})
	}
	if err := s.batch(qs); err != nil {
		return nil, err
	}
	// Most responders send everything at once; ask only for what is missing.
	qs = nil
	type instance struct{ name, typ string }
	var found []instance
	for _, t := range types {
		for _, name := range targets(s.Find(t, dnsmsg.TypePTR)) {
			found = append(found, instance{name, t})
			for _, typ := range []uint16{dnsmsg.TypeSRV, dnsmsg.TypeTXT} {
				if len(s.Find(name, typ)) == 0 {
					qs = append(qs, dnsmsg.Question{Name: name, Type: typ})
				}
			}
		}
	}
	if err := s.batch(qs); err != nil {
		return nil, err
	}
	qs = nil
	asked := map[string]bool{}
	for _, i := range found {
		for _, r := range s.Find(i.name, dnsmsg.TypeSRV) {
			host, _, err := dnsmsg.DecodeName(r.Data, 6)
			if err != nil || asked[dnsmsg.LowerName(host)] || len(s.Find(host, dnsmsg.TypeA))+len(s.Find(host, dnsmsg.TypeAAAA)) > 0 {
				continue
			}
			asked[dnsmsg.LowerName(host)] = true
			qs = append(qs, dnsmsg.Question{Name: host, Type: dnsmsg.TypeA}, dnsmsg.Question{Name: host, Type: dnsmsg.TypeAAAA})
		}
	}
	if err := s.batch(qs); err != nil {
		return nil, err
	}
	out := []Service{}
	for _, i := range found {
		sv := Service{Name: i.name, Type: i.typ, Instance: strings.TrimSuffix(i.name, "."+i.typ)}
		if l := dnsmsg.Labels(i.name); len(l) > 0 {
			if b, err := dnsmsg.Unescape(l[0]); err == nil {
				sv.Instance = clean(b)
			}
		}
		from := map[string]bool{}
		for _, r := range append(s.Find(i.typ, dnsmsg.TypePTR), s.Find(i.name, dnsmsg.TypeSRV)...) {
			if n, _, err := dnsmsg.DecodeName(r.Data, 0); r.Type == dnsmsg.TypeSRV || err == nil && dnsmsg.EqualName(n, i.name) {
				from[r.From.String()] = true
			}
		}
		for f := range from {
			sv.From = append(sv.From, f)
		}
		sort.Strings(sv.From)
		for _, r := range s.Find(i.name, dnsmsg.TypeSRV) {
			if host, _, err := dnsmsg.DecodeName(r.Data, 6); err == nil {
				sv.Host, sv.Port = dnsmsg.Dotted(host), int(binary.BigEndian.Uint16(r.Data[4:]))
			}
		}
		addrs := map[string]bool{}
		for _, typ := range []uint16{dnsmsg.TypeA, dnsmsg.TypeAAAA} {
			for _, r := range s.Find(sv.Host, typ) {
				if !addrs[r.Text] {
					addrs[r.Text] = true
					sv.Addresses = append(sv.Addresses, r.Text)
				}
			}
		}
		if txt := s.Find(i.name, dnsmsg.TypeTXT); len(txt) > 0 {
			for d := txt[0].Data; len(d) > 0 && int(d[0]) < len(d); d = d[1+int(d[0]):] {
				if d[0] > 0 {
					sv.Text = append(sv.Text, clean(d[1:1+int(d[0])]))
				}
			}
		}
		switch {
		case sv.Host == "":
			sv.Problem = "announced, but no SRV record came"
		case len(sv.Addresses) == 0:
			sv.Problem = "the host has no address"
		}
		out = append(out, sv)
	}
	return out, nil
}

// clean makes text from the network safe to print.
func clean(b []byte) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r >= 0x80 && r < 0xA0 || r == '\uFFFD' {
			return '?'
		}
		return r
	}, string(b))
}

// Conflicts finds names that two devices claim with different data. Devices
// must settle this between them (RFC 6762 section 9), so it is a fault. For
// addresses it may be a single device connected twice to the network, by cable
// and wireless, that gives in each interface only the address of that one (RFC
// 6762 section 14): nothing in the answers tells the two cases apart.
func (s *Session) Conflicts() []string {
	// A device with several addresses answers from each of them, so those that
	// appear together in a record set are the same device.
	device := map[string]string{}
	var root func(string) string
	root = func(a string) string {
		if p, ok := device[a]; ok && p != a {
			return root(p)
		}
		return a
	}
	type claim struct {
		name string
		typ  uint16
	}
	claims := map[claim]map[string]map[string]bool{} // who says what
	for _, r := range s.records {
		if r.Type != dnsmsg.TypeA && r.Type != dnsmsg.TypeAAAA && r.Type != dnsmsg.TypeSRV {
			continue
		}
		from := r.From.WithZone("").String()
		if r.Type != dnsmsg.TypeSRV {
			device[root(r.Text)] = root(from)
		}
		k := claim{dnsmsg.LowerName(r.Name), r.Type}
		if claims[k] == nil {
			claims[k] = map[string]map[string]bool{}
		}
		if claims[k][from] == nil {
			claims[k][from] = map[string]bool{}
		}
		claims[k][from][r.Text] = true
	}
	var out []string
	for k, by := range claims {
		groups := map[string]map[string]bool{}
		for from, data := range by {
			g := root(from)
			if groups[g] == nil {
				groups[g] = map[string]bool{}
			}
			for d := range data {
				groups[g][d] = true
			}
		}
		if len(groups) < 2 {
			continue
		}
		var said []string
		different := map[string]bool{}
		for g, data := range groups {
			var list []string
			for d := range data {
				list = append(list, d)
			}
			sort.Strings(list)
			text := strings.Join(list, ", ")
			different[text] = true
			said = append(said, g+" says "+text)
		}
		if len(different) > 1 {
			sort.Strings(said)
			text := fmt.Sprintf("%s %s: %s", k.name, dnsmsg.TypeName(k.typ), strings.Join(said, "; "))
			if k.typ != dnsmsg.TypeSRV {
				text += " (or it is one device with several interfaces in this network)"
			}
			out = append(out, text)
		}
	}
	sort.Strings(out)
	return out
}
