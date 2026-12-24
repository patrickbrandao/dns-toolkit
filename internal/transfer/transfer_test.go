package transfer

import (
	"errors"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
)

func soa(serial byte) dnsmsg.RR {
	data := make([]byte, 22)
	data[5] = serial
	return dnsmsg.RR{Name: "x.test", Type: dnsmsg.TypeSOA, Class: dnsmsg.ClassIN, Data: data}
}

func TestKinds(t *testing.T) {
	a := dnsmsg.RR{Name: "x.test", Type: dnsmsg.TypeA, Class: dnsmsg.ClassIN, Data: []byte{1, 2, 3, 4}}
	for name, tc := range map[string]struct {
		messages [][]dnsmsg.RR
		typ      uint16
		kind     string // empty: must fail
	}{
		"full":             {[][]dnsmsg.RR{{soa(5), a, soa(5)}}, dnsmsg.TypeAXFR, Full},
		"several messages": {[][]dnsmsg.RR{{soa(5)}, {a}, {a, soa(5)}}, dnsmsg.TypeAXFR, Full},
		"full as IXFR":     {[][]dnsmsg.RR{{soa(5), a, soa(5)}}, dnsmsg.TypeIXFR, Full},
		"incremental":      {[][]dnsmsg.RR{{soa(5), soa(4), a, soa(5), a, soa(5)}}, dnsmsg.TypeIXFR, Incremental},
		"nothing new":      {[][]dnsmsg.RR{{soa(4)}}, dnsmsg.TypeIXFR, Current},
		"no SOA":           {[][]dnsmsg.RR{{a, soa(5)}}, dnsmsg.TypeAXFR, ""},
		"extra record":     {[][]dnsmsg.RR{{soa(5), a, soa(5), a}}, dnsmsg.TypeAXFR, ""},
		"never ends":       {[][]dnsmsg.RR{{soa(5), a}}, dnsmsg.TypeAXFR, ""},
		"empty":            {[][]dnsmsg.RR{{}}, dnsmsg.TypeAXFR, ""},
	} {
		// Several answers to one query need a server of our own.
		srv := serve(t, tc.messages)
		res, err := Run(srv, "x.test", tc.typ, 4, nil)
		if (err == nil) != (tc.kind != "") || err == nil && res.Kind != tc.kind {
			t.Errorf("%s: %+v, %v", name, res, err)
		}
	}
}

func TestRefused(t *testing.T) {
	s, err := mockdns.Start(mockdns.Options{TCP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	srv, _ := answer.ParseServer(s.TCPAddr, time.Second, false)
	var refused *RefusedError
	if _, err := Run(srv, "other.test", dnsmsg.TypeAXFR, 0, nil); !errors.As(err, &refused) {
		t.Errorf("got %v", err)
	}
}
