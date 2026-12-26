package dnsmdns

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"dnstoolkit/internal/mockdns"
)

func exec(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"-4", "-6"}, {"-wait", "0s"}, {"-service", "http"}, {"-service", "_http._tcp", "x"}, {"x", "NOPE"},
		{"-to", "x"}, {"-to", "127.0.0.1", "-i", "lo"}, {"-i", "nonexistent0"}, {strings.Repeat("a", 64)}, {"-nope"}} {
		if code, out, errOut := exec(args...); code != 2 || errOut == "" || out != "" {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}

// Asks a responder on the loopback, without multicast.
func TestResponder(t *testing.T) {
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "local", Records: `@ SOA x.local x.local 1 2 1 9 1
		_services._dns-sd._udp.local PTR _http._tcp.local
		_http._tcp.local PTR web._http._tcp.local
		web._http._tcp.local SRV 0 0 8080 host.local
		web._http._tcp.local TXT path=/
		host.local A 192.0.2.5`})
	if err != nil {
		t.Fatal(err)
	}
	s, err := mockdns.Start(mockdns.Options{UDP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	lab := []string{"-to", s.UDPAddr, "-wait", "150ms"}
	if code, out, errOut := exec(append(lab, "host")...); code != 0 || !strings.Contains(out, "host.local. 300 IN A 192.0.2.5  from 127.0.0.1") {
		t.Errorf("name = %d\n%s%s", code, out, errOut)
	}
	if code, _, errOut := exec(append(lab, "nobody")...); code != 1 || !strings.Contains(errOut, "nothing answered") {
		t.Errorf("nobody = %d %s", code, errOut)
	}
	if code, out, errOut := exec(append(lab, "-strict")...); code != 0 || !strings.Contains(out, "host.local. port 8080  192.0.2.5") {
		t.Errorf("services = %d\n%s%s", code, out, errOut)
	}
	code, out, _ := exec(append(lab, "-json", "-service", "_http._tcp")...)
	var res struct {
		Services []struct {
			Instance string
			Port     int
		}
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != 0 || len(res.Services) != 1 || res.Services[0].Instance != "web" || res.Services[0].Port != 8080 {
		t.Errorf("-json = %d, %v\n%s", code, err, out)
	}
}
