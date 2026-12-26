package query

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/ui"
	"dnstoolkit/internal/zonefile"
)

var opcodes = map[int]string{0: "QUERY", 1: "IQUERY", 2: "STATUS", 4: "NOTIFY", 5: "UPDATE", 6: "DSO"}

// OpcodeName is the mnemonic of an opcode.
func OpcodeName(o int) string {
	if n, ok := opcodes[o]; ok {
		return n
	}
	return fmt.Sprintf("OPCODE%d", o)
}

// OpcodeByName is the inverse of OpcodeName; numbers are accepted too.
func OpcodeByName(s string) (int, bool) {
	for o := 0; o < 16; o++ {
		if strings.EqualFold(s, OpcodeName(o)) || s == fmt.Sprint(o) {
			return o, true
		}
	}
	return 0, false
}

// Flags lists the header bits that are set, as dig does.
func Flags(m *dnsmsg.Message) []string {
	out := []string{}
	for _, f := range []struct {
		bit  uint16
		name string
	}{{dnsmsg.FlagQR, "qr"}, {dnsmsg.FlagAA, "aa"}, {dnsmsg.FlagTC, "tc"}, {dnsmsg.FlagRD, "rd"}, {dnsmsg.FlagRA, "ra"},
		{0x40, "z"}, {dnsmsg.FlagAD, "ad"}, {dnsmsg.FlagCD, "cd"}} {
		if m.Flags&f.bit != 0 {
			out = append(out, f.name)
		}
	}
	return out
}

// Line writes a record of a message as in a zone file.
func Line(m *dnsmsg.Message, rr dnsmsg.RR) string {
	if data, err := m.Expand(rr); err == nil {
		rr.Data = data
		return zonefile.Format(rr)
	}
	return fmt.Sprintf(`%s %d %s %s \# %d %X ; malformed`, dnsmsg.Dotted(rr.Name), rr.TTL, dnsmsg.ClassName(rr.Class), dnsmsg.TypeName(rr.Type), len(rr.Data), rr.Data)
}

// Option is an EDNS option of an answer.
type Option struct {
	Code uint16 `json:"code"`
	Name string `json:"name"`
	Text string `json:"text"`
}

// EDNS describes the OPT record of an answer.
type EDNS struct {
	Version uint8    `json:"version"`
	UDPSize uint16   `json:"udp_size"`
	DO      bool     `json:"do"`
	Options []Option `json:"options,omitempty"`
}

// TLS describes the session of a DoT or DoH answer.
type TLS struct {
	Version string `json:"version"`
	Cipher  string `json:"cipher"`
	ALPN    string `json:"alpn,omitempty"`
	Subject string `json:"subject"`
	Expires string `json:"certificate_expires"`
	Pin     string `json:"pin"`
}

// View is a reply in a form for JSON; Text writes the same for people.
type View struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Server     string   `json:"server"`
	Error      string   `json:"error,omitempty"`
	Transport  string   `json:"transport,omitempty"`
	Retried    bool     `json:"retried_over_tcp,omitempty"`
	LatencyMS  float64  `json:"latency_ms"`
	Size       int      `json:"size,omitempty"`
	ID         uint16   `json:"id"`
	Opcode     string   `json:"opcode,omitempty"`
	Rcode      string   `json:"rcode,omitempty"`
	Flags      []string `json:"flags,omitempty"`
	EDNS       *EDNS    `json:"edns,omitempty"`
	TSIG       string   `json:"tsig,omitempty"`
	HTTP       string   `json:"http,omitempty"`
	TLS        *TLS     `json:"tls,omitempty"`
	Question   []string `json:"question,omitempty"`
	Answer     []string `json:"answer,omitempty"`
	Authority  []string `json:"authority,omitempty"`
	Additional []string `json:"additional,omitempty"`
	Hex        string   `json:"hex,omitempty"`

	// Of the records of the answer, when they were judged: their scores, and the types
	// of which only the format was checked.
	Checks   []report.RecordScore `json:"checks,omitempty"`
	Unjudged []string             `json:"unjudged,omitempty"`

	short       []string
	expectError string
}

// Describe builds the view of a reply, which may be partial when err is set.
func Describe(srv answer.Server, q Query, r *Reply, err error, withHex bool) *View {
	v := &View{Name: dnsmsg.Dotted(q.Name), Type: dnsmsg.TypeName(q.Type), Server: srv.String()}
	if err != nil {
		v.Error = client.DescribeErr(err)
	}
	if r == nil {
		return v
	}
	v.Transport, v.Retried, v.LatencyMS, v.HTTP, v.TLS = r.Transport, r.Retried, report.Millis(r.Latency), r.HTTP, describeTLS(r.TLS)
	m := r.Msg
	if m == nil {
		return v
	}
	v.Size, v.ID, v.Opcode, v.Rcode, v.Flags = len(m.Wire), m.ID, OpcodeName(m.Opcode()), m.ExtendedRcodeName(), Flags(m)
	if withHex {
		v.Hex = hex.EncodeToString(m.Wire)
	}
	if q.Key != nil {
		v.TSIG = "ok"
		if r.TSIG != nil {
			v.TSIG = r.TSIG.Error()
		}
	}
	for _, qq := range m.Questions {
		v.Question = append(v.Question, fmt.Sprintf("%s %s %s", dnsmsg.Dotted(qq.Name), dnsmsg.ClassName(qq.Class), dnsmsg.TypeName(qq.Type)))
	}
	lines := func(rrs []dnsmsg.RR) (out []string) {
		for _, rr := range rrs {
			switch rr.Type {
			case dnsmsg.TypeOPT:
				info, oerr := dnsmsg.ParseOPT(rr)
				v.EDNS = &EDNS{Version: info.Version, UDPSize: info.UDPSize, DO: info.DO}
				for _, o := range info.Options {
					name, text := OptionText(o)
					v.EDNS.Options = append(v.EDNS.Options, Option{o.Code, name, text})
				}
				if oerr != nil && v.Error == "" {
					v.Error = "malformed OPT record: " + oerr.Error()
				}
			case dnsmsg.TypeTSIG:
			default:
				out = append(out, Line(m, rr))
			}
		}
		return out
	}
	v.Answer, v.Authority, v.Additional = lines(m.Answers), lines(m.Authorities), lines(m.Additionals)
	for _, l := range v.Answer {
		v.short = append(v.short, strings.SplitN(l, " ", 5)[4])
	}
	return v
}

func describeTLS(s *tls.ConnectionState) *TLS {
	if s == nil || len(s.PeerCertificates) == 0 {
		return nil
	}
	cert := s.PeerCertificates[0]
	return &TLS{
		Version: tls.VersionName(s.Version), Cipher: tls.CipherSuiteName(s.CipherSuite), ALPN: s.NegotiatedProtocol,
		Subject: client.Clean(cert.Subject.String()), Expires: cert.NotAfter.UTC().Format("2006-01-02"),
		Pin: base64.StdEncoding.EncodeToString(client.KeyPin(cert)),
	}
}

// Faulty reports whether a record of the answer has a failure or a warning.
func (v *View) Faulty() bool {
	for _, c := range v.Checks {
		if c.Score < 100 {
			return true
		}
	}
	return false
}

// Expect records that the answer must have this RCODE.
func (v *View) Expect(rcode string) {
	if v.Error == "" && !strings.EqualFold(v.Rcode, rcode) {
		v.expectError = fmt.Sprintf("the RCODE is %s, not %s", v.Rcode, strings.ToUpper(rcode))
		v.Error = v.expectError
	}
}

// OK reports whether there was a valid answer.
func (v *View) OK() bool { return v.Error == "" && (v.TSIG == "" || v.TSIG == "ok") }

// Short writes only the data of the answer.
func (v *View) Short(w io.Writer) {
	for _, s := range v.short {
		fmt.Fprintln(w, s)
	}
}

// Text writes the whole reply in the colours of p.
func (v *View) Text(w io.Writer, p *ui.Printer) {
	note := func(format string, a ...any) { fmt.Fprintln(w, p.Dim(";; "+fmt.Sprintf(format, a...))) }
	if v.Rcode != "" {
		status := report.StatusWarn
		if v.Rcode == "NOERROR" {
			status = report.StatusPass
		}
		fmt.Fprintln(w, p.Dim(";; "+v.Opcode+", status ")+p.Paint(status, v.Rcode)+p.Dim(fmt.Sprintf(", id %d, flags: %s", v.ID, strings.Join(v.Flags, " "))))
	}
	if v.EDNS != nil {
		do := ""
		if v.EDNS.DO {
			do = ", DO"
		}
		note("EDNS version %d, UDP %d%s", v.EDNS.Version, v.EDNS.UDPSize, do)
		for _, o := range v.EDNS.Options {
			note("  %s: %s", o.Name, o.Text)
		}
	}
	for _, s := range []struct {
		title string
		lines []string
	}{{"question", v.Question}, {"answer", v.Answer}, {"authority", v.Authority}, {"additional", v.Additional}} {
		if len(s.lines) == 0 {
			continue
		}
		note("%s", s.title)
		for _, l := range s.lines {
			if s.title == "question" {
				l = p.Dim(";" + l)
			} else {
				l = p.Record(l)
			}
			fmt.Fprintln(w, l)
		}
	}
	if len(v.Checks) > 0 {
		good := 0
		for _, c := range v.Checks {
			if c.Score == 100 {
				good++
			}
		}
		note("content of the records: %d of %d with 100 points", good, len(v.Checks))
		for _, c := range v.Checks {
			if len(c.Problems) > 0 {
				p.RecordScore(c)
			}
		}
	}
	if len(v.Unjudged) > 0 {
		note("only the format was checked of %s", strings.Join(v.Unjudged, ", "))
	}
	if v.Hex != "" {
		note("%s", v.Hex)
	}
	if v.TLS != nil {
		note("%s, %s, certificate of %s until %s", v.TLS.Version, v.TLS.Cipher, v.TLS.Subject, v.TLS.Expires)
		note("  public key pin: %s", v.TLS.Pin)
	}
	if v.HTTP != "" {
		note("%s", v.HTTP)
	}
	if v.TSIG != "" {
		note("TSIG: %s", v.TSIG)
	}
	if v.Size > 0 {
		how := v.Transport
		if v.Retried {
			how += " after a truncated UDP answer"
		}
		note("%.2f ms, %d bytes, %s, %s", v.LatencyMS, v.Size, v.Server, how)
	}
}
