package answer

import (
	"errors"
	"fmt"
	"strings"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/zonefile"
)

// CheckValue reports whether text can be the data of a record of the type. It is
// written as in a zone file, but text records need no quotes.
func CheckValue(typ, text string) error {
	if _, err := valueKey(typ, text); err != nil {
		return fmt.Errorf("%q is not the data of a record of type %s: %w", text, typ, err)
	}
	return nil
}

// Missing returns the first of the values wanted that is not in got, the data of
// records of the type. Different ways to write the same value are equal, such as
// those of an IPv6 address, and the letter case does not matter.
func Missing(typ string, got, want []string) (value string, missing bool) {
	have := map[string]bool{}
	for _, g := range got {
		have["text "+simple(g)] = true
		if k, err := valueKey(typ, g); err == nil {
			have["data "+k] = true
		}
	}
	for _, w := range want {
		k, err := valueKey(typ, w)
		if !have["text "+simple(w)] && (err != nil || !have["data "+k]) {
			return w, true
		}
	}
	return "", false
}

// simple is text without letter case, final dot and the quotes of strings.
func simple(s string) string {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	return strings.ToLower(strings.Trim(strings.ReplaceAll(s, `" "`, ""), `"`))
}

// valueKey is equal for values that mean the same.
func valueKey(typ, text string) (string, error) {
	text = strings.TrimSpace(text)
	isText := typ == "TXT" || typ == "SPF"
	switch {
	case text == "":
		return "", errors.New("it is empty")
	case isText && !strings.HasPrefix(text, `"`):
		return strings.ToLower(text), nil
	}
	rr, err := zonefile.ParseRecord("x. 0 IN "+typ+" "+text, ".", 0)
	if err != nil {
		return "", errors.New(strings.TrimPrefix(err.Error(), "x "+typ+": "))
	}
	if isText { // how the text is split does not matter
		var all []byte
		for d := rr.Data; len(d) > 0 && int(d[0]) < len(d); d = d[1+int(d[0]):] {
			all = append(all, d[1:1+int(d[0])]...)
		}
		return strings.ToLower(string(all)), nil
	}
	data, err := dnsmsg.LowerNames(rr.Type, rr.Data)
	return string(data), err
}
