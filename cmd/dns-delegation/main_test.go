package main

import (
	"bytes"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"dnstoolkit/internal/mockdns"
)

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{}, {"a.test", "b.test"}, {"."}, {"bad..name"}, {"-root", "ns.example", "a.test"},
		{"-port", "0", "a.test"}, {"-timeout", "0s", "a.test"}, {"-nope"},
	} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 2 || errOut.Len() == 0 || out.Len() != 0 {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", args, code, out.String(), errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"-version"}, &out, &errOut); code != 0 || !strings.HasPrefix(out.String(), prog) {
		t.Errorf("-version = %d %q", code, out.String())
	}
}

// Runs the whole program against the lab over real sockets. The lab needs
// several loopback addresses, which only Linux has by default.
func TestLabOverSockets(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs 127.0.0.0/8 on the loopback interface")
	}
	servers, err := mockdns.StartLab(15533)
	if err != nil {
		t.Skip("cannot start the lab:", err)
	}
	for _, s := range servers {
		defer s.Stop()
	}
	for zone, want := range map[string]int{"good.test": 0, "lame.test": 1, "missing.test": 1} {
		var out, errOut bytes.Buffer
		code := run([]string{"-json", "-timeout", "500ms", "-root", mockdns.LabRoot, "-port", "15533", zone}, &out, &errOut)
		if code != want || !json.Valid(out.Bytes()) {
			t.Errorf("%s: exit %d, want %d; stdout %s", zone, code, want, out.String())
		}
	}
}
