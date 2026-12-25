package main

import (
	"encoding/json"
	"testing"
)

// A missing answer may be asked again; different keys never are.
func TestOnlySilent(t *testing.T) {
	for doc, want := range map[string]bool{
		`{"results":[{"id":"keys.consistent","status":"PASS"}]}`:                                          false,
		`{"results":[{"id":"keys.consistent","status":"WARN","detail":"a.root-servers.net: timeout"}]}`:   true,
		`{"inconclusive":"the keys of the zone could not be read","results":[]}`:                          true,
		`{"results":[{"id":"keys.consistent","status":"FAIL"}]}`:                                          false,
		`{"results":[{"id":"keys.consistent","status":"WARN"},{"id":"anchor.match","status":"FAIL"}]}`:    false,
		`{"inconclusive":"x","results":[{"id":"keys.signed","status":"FAIL"}]}`:                           false,
		`{"results":[{"id":"keys.consistent","status":"PASS"},{"id":"keys.algorithms","status":"WARN"}]}`: false,
	} {
		var r report
		if err := json.Unmarshal([]byte(doc), &r); err != nil {
			t.Fatal(err)
		}
		if got := onlySilent(r); got != want {
			t.Errorf("%s = %v", doc, got)
		}
	}
}
