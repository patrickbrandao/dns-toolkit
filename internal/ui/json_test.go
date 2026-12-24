package ui

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

func TestJSON(t *testing.T) {
	const in = "{\n  \"na\\\"me\": \"a \\\"b\\\\\",\n  \"n\": [-1.5e3, 0, true, null],\n  \"status\" : \"FAIL\",\n  \"e\": {}\n}"
	if got := (&Printer{}).JSON([]byte(in)); string(got) != in {
		t.Errorf("without colours: %s", got)
	}
	got := string((&Printer{Color: true}).JSON([]byte(in)))
	if plain := regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(got, ""); plain != in {
		t.Errorf("the text changed: %s", plain)
	}
	for _, want := range []string{Cyan + `"na\"me"` + Reset + ":", Green + `"a \"b\\"` + Reset, Yellow + "-1.5e3" + Reset,
		Magenta + "true" + Reset, Magenta + "null" + Reset, Cyan + `"status"` + Reset, Red + `"FAIL"` + Reset} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	for i := range in { // invalid JSON must not panic
		(&Printer{Color: true}).JSON([]byte(in[:i]))
	}
}

func TestRecord(t *testing.T) {
	p := &Printer{Out: &bytes.Buffer{}, Color: true}
	if got := p.Record("a.test. 60 IN TXT \"x y\""); !strings.HasSuffix(got, ` "x y"`) || !strings.Contains(got, Yellow+"TXT"+Reset) {
		t.Errorf("%q", got)
	}
	if got := p.Record("; comment"); got != "; comment" {
		t.Errorf("%q", got)
	}
}
