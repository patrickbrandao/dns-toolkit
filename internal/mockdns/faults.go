package mockdns

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/dnsmsg"
)

// MaxDelay is the longest delay of Faults, well below the time that a TCP
// connection of the server stays open.
const MaxDelay = 10 * time.Second

// Faults are the ways in which the server misbehaves, so that tools can be
// tested against broken servers. They apply to every transport, except where
// noted, and may be combined.
type Faults struct {
	Drop          int           // percentage of the queries left without answer
	Delay         time.Duration // before each answer
	Rcode         int           // answer everything with this RCODE, if not 0
	Truncate      bool          // over UDP, send only empty answers with TC=1
	Oversize      bool          // over UDP, ignore the client's buffer size: TC is never set
	WrongID       bool          // change the ID of the answers
	NoEDNS        bool          // ignore the OPT record, as servers before EDNS
	RejectEDNS    bool          // answer FORMERR, with only the header, to queries with EDNS
	BadVers       bool          // answer BADVERS to every EDNS version
	UnknownOption bool          // answer FORMERR to EDNS options that are not known
	UnknownFlag   bool          // answer FORMERR to EDNS flags that are not known
	EchoFlags     bool          // copy unknown EDNS flags to the answer
	AlwaysOPT     bool          // send an OPT record to clients without EDNS
	ClearDO       bool          // do not copy the DO bit to the answer
	OpenResolver  bool          // answer about names outside the zone, instead of REFUSED
	RefuseTCP     bool          // answer REFUSED over every transport but UDP
}

// FaultNames describes the values that ParseFaults accepts, in display order.
var FaultNames = [][2]string{
	{"drop[=<percent>]", "do not answer, or not this share of the queries"},
	{"delay=<duration>", "wait before each answer, at most " + MaxDelay.String()},
	{"servfail", "answer everything with SERVFAIL"},
	{"refused", "answer everything with REFUSED"},
	{"truncate", "over UDP, send only empty answers with TC=1"},
	{"oversize", "over UDP, ignore the client's buffer size and never set TC"},
	{"wrong-id", "answer with another ID"},
	{"no-edns", "ignore EDNS, as very old servers"},
	{"reject-edns", "answer FORMERR to queries with EDNS, as servers without it must"},
	{"badvers", "answer BADVERS to every EDNS version"},
	{"unknown-option", "answer FORMERR to unknown EDNS options"},
	{"unknown-flag", "answer FORMERR to unknown EDNS flags"},
	{"echo-flags", "copy unknown EDNS flags to the answer"},
	{"always-opt", "send an OPT record also to clients without EDNS"},
	{"clear-do", "do not copy the DO bit of the query"},
	{"open-resolver", "resolve any name for anyone, with large answers"},
	{"refuse-tcp", "answer REFUSED over every transport but UDP"},
}

// ParseFaults reads a comma-separated list such as "drop=20,delay=50ms".
func ParseFaults(s string) (Faults, error) {
	var f Faults
	if strings.TrimSpace(s) == "" {
		return f, nil
	}
	for _, item := range strings.Split(s, ",") {
		name, value, hasValue := strings.Cut(strings.TrimSpace(item), "=")
		if hasValue && name != "drop" && name != "delay" {
			return Faults{}, fmt.Errorf("fault %q takes no value", name)
		}
		rcode := 0
		switch name {
		case "drop":
			f.Drop = 100
			if hasValue {
				n, err := strconv.Atoi(strings.TrimSuffix(value, "%"))
				if err != nil || n < 1 || n > 100 {
					return Faults{}, fmt.Errorf("invalid drop %q: use a percentage from 1 to 100", value)
				}
				f.Drop = n
			}
		case "delay":
			d, err := time.ParseDuration(value)
			if err != nil || d <= 0 || d > MaxDelay {
				return Faults{}, fmt.Errorf("invalid delay %q: use a duration such as 200ms, at most %s", value, MaxDelay)
			}
			f.Delay = d
		case "servfail":
			rcode = dnsmsg.RcodeServFail
		case "refused":
			rcode = dnsmsg.RcodeRefused
		case "truncate":
			f.Truncate = true
		case "oversize":
			f.Oversize = true
		case "wrong-id":
			f.WrongID = true
		case "no-edns":
			f.NoEDNS = true
		case "reject-edns":
			f.RejectEDNS = true
		case "badvers":
			f.BadVers = true
		case "unknown-option":
			f.UnknownOption = true
		case "unknown-flag":
			f.UnknownFlag = true
		case "echo-flags":
			f.EchoFlags = true
		case "always-opt":
			f.AlwaysOPT = true
		case "clear-do":
			f.ClearDO = true
		case "open-resolver":
			f.OpenResolver = true
		case "refuse-tcp":
			f.RefuseTCP = true
		default:
			return Faults{}, fmt.Errorf("unknown fault %q", name)
		}
		if rcode != 0 {
			if f.Rcode != 0 && f.Rcode != rcode {
				return Faults{}, fmt.Errorf("servfail and refused exclude each other")
			}
			f.Rcode = rcode
		}
	}
	if f.Truncate && f.Oversize {
		return Faults{}, fmt.Errorf("truncate and oversize exclude each other")
	}
	return f, nil
}

// drop decides whether the next query stays without answer. The dropped ones
// are spread evenly, so that their number is exact.
func (s *Server) drop() bool {
	if s.faults.Drop == 0 {
		return false
	}
	n, share := s.queries.Add(1), uint64(s.faults.Drop)
	return n*share/100 != (n-1)*share/100
}

// wait applies the delay; it returns false when the server is stopping.
func (s *Server) wait() bool {
	if s.faults.Delay == 0 {
		return true
	}
	t := time.NewTimer(s.faults.Delay)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-s.closed:
		return false
	}
}

// answer runs the handler and applies the faults of the message itself.
func (s *Server) answer(req *dnsmsg.Message) *dnsmsg.Message {
	resp := s.faultyAnswer(req)
	if s.faults.WrongID {
		resp.ID++
	}
	return resp
}

func (s *Server) faultyAnswer(req *dnsmsg.Message) *dnsmsg.Message {
	f := s.faults
	if f == (Faults{}) {
		return s.handler(req)
	}
	if f.NoEDNS {
		req.Additionals = withoutOPT(req.Additionals)
	}
	var info dnsmsg.OPTInfo
	opt, edns := req.OPT()
	if edns {
		var err error
		if info, err = dnsmsg.ParseOPT(opt); err != nil {
			edns = false
		}
	}
	fail := func(rcode int) *dnsmsg.Message {
		resp := &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR | req.Flags&(dnsmsg.FlagRD|0x7800), Questions: req.Questions}
		resp.SetRcode(rcode)
		if edns {
			resp.AddOPT(1232, info.DO, uint8(rcode>>4), 0, nil)
		}
		return resp
	}
	var resp *dnsmsg.Message
	switch {
	case f.Rcode != 0:
		resp = fail(f.Rcode)
	case edns && f.RejectEDNS:
		resp = &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR | req.Flags&(dnsmsg.FlagRD|0x7800)}
		resp.SetRcode(dnsmsg.RcodeFormErr)
	case edns && f.BadVers:
		resp = fail(dnsmsg.RcodeBadVers)
	case edns && f.UnknownFlag && info.Z != 0, edns && f.UnknownOption && hasUnknownOption(info):
		resp = fail(dnsmsg.RcodeFormErr)
	default:
		resp = s.handler(req)
		if f.OpenResolver && resp.Rcode() == dnsmsg.RcodeRefused {
			resolve(req, resp, info.DO)
		}
	}
	if !edns && f.AlwaysOPT {
		resp.AddOPT(1232, false, 0, 0, nil)
	}
	for i := range resp.Additionals {
		if resp.Additionals[i].Type != dnsmsg.TypeOPT {
			continue
		}
		if f.EchoFlags {
			resp.Additionals[i].TTL |= uint32(info.Z)
		}
		if f.ClearDO {
			resp.Additionals[i].TTL &^= 0x8000
		}
	}
	return resp
}

// resolve turns a refusal into what a resolver open to anyone would answer. The
// data is invented, and large enough to be worth abusing.
func resolve(req, resp *dnsmsg.Message, do bool) {
	q := req.Questions[0]
	if q.Class != dnsmsg.ClassIN || q.Type == dnsmsg.TypeAXFR {
		return
	}
	resp.SetRcode(dnsmsg.RcodeNoError)
	resp.Flags = resp.Flags&^dnsmsg.FlagAA | dnsmsg.FlagRA
	if q.Type == dnsmsg.TypeA || q.Type == dnsmsg.TypeANY {
		resp.Answers = append(resp.Answers, rr(q.Name, dnsmsg.TypeA, []byte{192, 0, 2, 99}))
	}
	if q.Type == dnsmsg.TypeTXT || q.Type == dnsmsg.TypeANY {
		resp.Answers = append(resp.Answers, rr(q.Name, dnsmsg.TypeTXT, txtData(bigTXT, bigTXT)), rr(q.Name, dnsmsg.TypeTXT, txtData(bigTXT, bigTXT, bigTXT)))
	}
	if q.Type == dnsmsg.TypeDNSKEY {
		resp.Answers = signedAnswers(q.Name, q.Type, do)
	}
}

// hasUnknownOption reports options other than the ones the fixture answers.
func hasUnknownOption(info dnsmsg.OPTInfo) bool {
	for _, o := range info.Options {
		if o.Code != dnsmsg.EDNSOptionNSID && o.Code != dnsmsg.EDNSOptionCookie {
			return true
		}
	}
	return false
}

func withoutOPT(rrs []dnsmsg.RR) []dnsmsg.RR {
	var out []dnsmsg.RR
	for _, rr := range rrs {
		if rr.Type != dnsmsg.TypeOPT {
			out = append(out, rr)
		}
	}
	return out
}
