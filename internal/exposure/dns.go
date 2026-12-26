package exposure

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"syscall"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

// Probe is one question over UDP and the size of what came back.
type Probe struct {
	Question      string  `json:"question"` // name and type
	EDNS          bool    `json:"edns"`     // asked with DO=1 and a buffer of 4096 bytes
	Rcode         string  `json:"rcode,omitempty"`
	RA            bool    `json:"ra"`
	AA            bool    `json:"aa"`
	TC            bool    `json:"tc"`
	Answers       int     `json:"answers"`
	RequestBytes  int     `json:"request_bytes"`
	ResponseBytes int     `json:"response_bytes"`
	Factor        float64 `json:"factor"` // response over request, in bytes of UDP payload
	LatencyMS     float64 `json:"latency_ms,omitempty"`
	Error         string  `json:"error,omitempty"` // no answer, or what is wrong with it

	Latency time.Duration `json:"-"`

	name string
	typ  uint16
	size bool            // asked without EDNS for the size of the answer
	err  error           // of the network, when nothing came
	msg  *dnsmsg.Message // nil when it cannot be read
}

// Answered reports whether anything came back, even if it is malformed: its
// bytes would reach the victim of a forged query all the same.
func (p Probe) Answered() bool { return p.ResponseBytes > 0 }

// Size says how large the answer was.
func (p Probe) Size() string {
	return fmt.Sprintf("%s: %d bytes for a query of %d (%.1fx)", p.Question, p.ResponseBytes, p.RequestBytes, p.Factor)
}

func (p *Probe) received(raw []byte) {
	p.ResponseBytes = len(raw)
	p.Factor = math.Round(10*float64(len(raw))/float64(p.RequestBytes)) / 10
}

// Prober asks one server over UDP.
type Prober struct {
	Client  client.Client
	Retries int // after an answer that did not come

	// Wait is called before each datagram, to limit the rate. It may be nil.
	Wait func(context.Context) error
}

// exchange sends raw until something comes back, at most 1+Retries times.
func (p *Prober) exchange(ctx context.Context, raw []byte) (resp []byte, lat time.Duration, err error) {
	for i := 0; i <= p.Retries; i++ {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		if p.Wait != nil {
			if err := p.Wait(ctx); err != nil {
				return nil, 0, err
			}
		}
		resp, lat, err = p.Client.QueryUDP(raw)
		if !client.IsTimeout(err) {
			break
		}
	}
	return resp, lat, err
}

// Ask sends a question with RD=1. With edns, it accepts large answers and asks
// for the signatures, as whoever wants the largest answer would.
func (p *Prober) Ask(ctx context.Context, name string, typ uint16, edns bool) Probe {
	out := Probe{Question: dnsmsg.Dotted(name) + " " + dnsmsg.TypeName(typ), EDNS: edns, name: name, typ: typ}
	raw, id, err := client.BuildQuery(client.QuerySpec{Name: name, Type: typ, RD: true, EDNS: edns, DO: edns, UDPSize: 4096})
	if err != nil {
		out.err, out.Error = err, err.Error()
		return out
	}
	out.RequestBytes = len(raw)
	resp, lat, err := p.exchange(ctx, raw)
	if err != nil {
		out.err, out.Error = err, client.DescribeErr(err)
		return out
	}
	out.received(resp)
	out.Latency, out.LatencyMS = lat, report.Millis(lat)
	m, err := dnsmsg.Unpack(resp)
	if err != nil {
		out.Error = "malformed: " + err.Error()
		return out
	}
	out.msg = m
	out.Rcode, out.RA, out.AA, out.TC, out.Answers = m.ExtendedRcodeName(), m.RA(), m.AA(), m.TC(), len(m.Answers)
	switch {
	case m.ID != id:
		out.Error = fmt.Sprintf("the ID of the answer is %d, not %d", m.ID, id)
	case !m.QR():
		out.Error = "it is not marked as an answer (QR=0)"
	case m.Opcode() != dnsmsg.OpcodeQuery:
		out.Error = fmt.Sprintf("the answer has the opcode %d", m.Opcode())
	case len(m.Questions) > 0 && (!dnsmsg.EqualName(m.Questions[0].Name, name) || m.Questions[0].Type != typ):
		out.Error = "the answer is about another question"
	}
	return out
}

// AskLarge asks for the largest answer, with EDNS. If the server refuses EDNS, that
// says nothing about the size of its real answers, so it is asked again without it.
func (p *Prober) AskLarge(ctx context.Context, name string, typ uint16) []Probe {
	x := p.Ask(ctx, name, typ, true)
	if x.Error != "" || !client.RefusesEDNS(x.msg) {
		return []Probe{x}
	}
	plain := p.Ask(ctx, name, typ, false)
	plain.size = true
	return []Probe{x, plain}
}

// Recursion is what an answer says about who the server resolves names for.
type Recursion string

const (
	Open          Recursion = "open"          // it resolved a name that is not its own
	Refused       Recursion = "refused"       // it answered, and did not resolve
	Unclear       Recursion = "unclear"       // it may resolve; this answer does not prove it
	Authoritative Recursion = "authoritative" // the name is its own, so nothing was proved
	Silent        Recursion = "silent"        // no answer
)

// Recursion judges the answer about a name that the server should not know. It
// speaks about the computer that asked: a resolver also answers like this to the
// clients that it is meant for.
func (p Probe) Recursion() (Recursion, string) {
	if !p.Answered() {
		return Silent, p.Error
	}
	if p.Error != "" {
		return Unclear, "invalid answer: " + p.Error
	}
	ra := "RA=0"
	if p.RA {
		ra = "RA=1"
	}
	rcode := p.msg.ExtRcode()
	switch {
	case rcode == dnsmsg.RcodeNoError && p.Answers > 0 && p.AA:
		return Authoritative, fmt.Sprintf("it serves %s itself (AA=1), which says nothing about recursion; ask for another name", dnsmsg.Dotted(p.name))
	case rcode == dnsmsg.RcodeNoError && p.Answers > 0:
		return Open, fmt.Sprintf("it resolved %s for this computer (%s, answers: %d)", p.Question, ra, p.Answers)
	case p.TC:
		return Refused, "over UDP it only says to use TCP (TC=1), where the address cannot be forged"
	case !p.RA:
		return Refused, fmt.Sprintf("it does not offer recursion (RA=0, %s)", p.Rcode)
	case rcode == dnsmsg.RcodeRefused, rcode == dnsmsg.RcodeNotAuth, rcode == dnsmsg.RcodeFormErr, rcode == dnsmsg.RcodeNotImp:
		return Refused, fmt.Sprintf("it did not resolve %s (%s)", p.Question, p.Rcode)
	case rcode == dnsmsg.RcodeNoError:
		return Unclear, fmt.Sprintf("it offers recursion (RA=1), but %s came without answers; ask for another name", p.Question)
	}
	return Unclear, fmt.Sprintf("it offers recursion (RA=1) and answered %s to %s; ask for another name", p.Rcode, p.Question)
}

// noAnswer tells an address where nothing listens from a problem on the way.
func noAnswer(err error) (State, bool) {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return StateClosed, true
	case client.IsTimeout(err), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EHOSTDOWN):
		return StateSilent, true
	}
	return "", false
}

// Largest is the answered probe with the highest factor, or nil.
func Largest(probes []Probe) *Probe {
	var out *Probe
	for i := range probes {
		if probes[i].Answered() && (out == nil || probes[i].Factor > out.Factor) {
			out = &probes[i]
		}
	}
	return out
}

// Dig is the command that repeats the probe by hand.
func (p Probe) Dig(server string, port int) string {
	options := "+noedns +noall +comments +answer"
	// Without +ignore and +notcp, dig would measure the answer over TCP.
	if p.EDNS {
		options = "+notcp +ignore +dnssec +bufsize=4096 +nocookie +noall +comments +stats"
	} else if p.size {
		options = "+notcp +ignore +noedns +noall +comments +stats"
	}
	at := ""
	if port != 53 {
		at = fmt.Sprintf(" -p %d", port)
	}
	return fmt.Sprintf("dig %s%s @%s -t %s %s", options, at, server, dnsmsg.TypeName(p.typ), quote(dnsmsg.Dotted(p.name)))
}

// quote protects a name for the shell when it has unusual characters.
func quote(s string) string {
	if strings.Trim(strings.ToLower(s), "abcdefghijklmnopqrstuvwxyz0123456789.-_") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
