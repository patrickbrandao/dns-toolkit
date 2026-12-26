package client

import (
	"errors"
	"testing"
	"time"

	"dnstoolkit/internal/dnsmsg"
)

// EDNS is optional, so its refusal is not an answer. Only that is asked again.
func TestAskOrdinary(t *testing.T) {
	rcode := func(rc int, opt bool) *dnsmsg.Message {
		m := &dnsmsg.Message{Flags: dnsmsg.FlagQR | uint16(rc&0xF)}
		if opt {
			m.AddOPT(1232, false, uint8(rc>>4), 0, nil)
		}
		return m
	}
	for name, tc := range map[string]struct {
		spec  QuerySpec
		first *dnsmsg.Message
		err   error
		calls int
	}{
		"answer":           {QuerySpec{EDNS: true}, rcode(0, true), nil, 1},
		"FORMERR":          {QuerySpec{EDNS: true}, rcode(dnsmsg.RcodeFormErr, false), nil, 2},
		"NOTIMP":           {QuerySpec{EDNS: true}, rcode(dnsmsg.RcodeNotImp, false), nil, 2},
		"FORMERR with OPT": {QuerySpec{EDNS: true}, rcode(dnsmsg.RcodeFormErr, true), nil, 1},
		"BADVERS":          {QuerySpec{EDNS: true}, rcode(16, true), nil, 1},
		"REFUSED":          {QuerySpec{EDNS: true}, rcode(dnsmsg.RcodeRefused, false), nil, 1},
		"no answer":        {QuerySpec{EDNS: true}, nil, errors.New("timeout"), 1},
		"DO=1":             {QuerySpec{EDNS: true, DO: true}, rcode(dnsmsg.RcodeFormErr, false), nil, 1},
		"options":          {QuerySpec{EDNS: true, Options: []dnsmsg.EDNSOption{{Code: 8}}}, rcode(dnsmsg.RcodeFormErr, false), nil, 1},
		"without EDNS":     {QuerySpec{}, rcode(dnsmsg.RcodeFormErr, false), nil, 1},
	} {
		calls := 0
		m, lat, noEDNS, err := AskOrdinary(tc.spec, func(q QuerySpec) (*dnsmsg.Message, time.Duration, error) {
			if calls++; calls == 1 {
				return tc.first, time.Second, tc.err
			}
			if q.EDNS {
				t.Errorf("%s: asked with EDNS again", name)
			}
			return rcode(0, false), time.Millisecond, nil
		})
		again := tc.calls == 2
		if calls != tc.calls || noEDNS != again || err != tc.err || (lat == time.Millisecond) != again || again && m.Rcode() != 0 || !again && m != tc.first {
			t.Errorf("%s: %d queries, noEDNS=%v, %v, %v, %v", name, calls, noEDNS, m, lat, err)
		}
	}
}
