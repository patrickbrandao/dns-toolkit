package checker

import (
	"regexp"
	"testing"
	"time"

	"dnscompliance/internal/mockdns"
)

var reID = regexp.MustCompile(`^[a-z]+\.[a-z0-9-]+$`)

func TestRegistryIDs(t *testing.T) {
	groups := map[string]bool{}
	for _, g := range suite {
		groups[g.group] = true
	}
	for id, ck := range registry {
		if !reID.MatchString(id) {
			t.Errorf("check ID %q is not <group>.<slug>", id)
		}
		if !groups[ck.Group] {
			t.Errorf("%s: group %q is not in the suite", id, ck.Group)
		}
	}
	for _, def := range capabilityDefs {
		if _, ok := registry[def.CheckID]; !ok {
			t.Errorf("capability %q points to unknown check %q", def.Name, def.CheckID)
		}
	}
}

func TestResultsCarryRegisteredIDs(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	host, port := splitHostPort(t, srv.UDPAddr)
	rep := Run(Config{Server: host, Port: port, TLSPort: 1, DoHURL: "https://127.0.0.1:1/",
		Timeout: 3 * time.Second, Names: []string{"example.test"}, Samples: 1})
	for _, res := range rep.Results {
		if res.Group == groupTypes {
			if !reID.MatchString(res.ID) {
				t.Errorf("bad record-type ID %q", res.ID)
			}
			continue
		}
		if ck, ok := registry[res.ID]; !ok || ck.Title != res.Check || ck.Group != res.Group {
			t.Errorf("result %q (%s / %s) does not match the registry", res.ID, res.Group, res.Check)
		}
	}
}
