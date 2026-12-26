package validate

import (
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/zonefile"
)

// Anchor is what is trusted without proof about the keys of a zone.
type Anchor struct {
	Zone string
	DS   [][]byte
	Keys []dnssec.Key
}

// rootAnchor has the keys of the root zone published by IANA
// (https://data.iana.org/root-anchors/root-anchors.xml).
const rootAnchor = `
. 172800 IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D
. 172800 IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16`

// Keys of the root, by their tags.
const (
	RootKey    uint16 = 38696 // KSK-2024, signs since 11 October 2026
	OldRootKey uint16 = 20326 // KSK-2017, to be revoked on 11 January 2027
)

// RootAnchor returns the anchor of the Internet root.
func RootAnchor() Anchor {
	a, err := ParseAnchors(rootAnchor)
	if err != nil {
		panic(err) // constant data, covered by tests
	}
	return a[0]
}

// Matches reports whether the anchor vouches for key.
func (a Anchor) Matches(key dnssec.Key) bool {
	for _, ds := range dnssec.ActiveDS(a.DS) {
		if ok, _ := dnsmsg.DSMatches(a.Zone, ds, key.Raw); ok {
			return true
		}
	}
	for _, k := range a.Keys {
		if string(k.Public) == string(key.Public) && k.Algorithm == key.Algorithm {
			return true
		}
	}
	return false
}

// Tags lists the key tags of the anchor.
func (a Anchor) Tags() []uint16 {
	var out []uint16
	for _, ds := range a.DS {
		out = append(out, uint16(ds[0])<<8|uint16(ds[1]))
	}
	for _, k := range a.Keys {
		out = append(out, k.Tag)
	}
	return out
}

// LoadAnchors reads the anchors from a file: DS or DNSKEY records as in a zone
// file, BIND's trust-anchors, or IANA's root-anchors.xml.
func LoadAnchors(path string) ([]Anchor, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	a, err := ParseAnchors(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}

// ParseAnchors is LoadAnchors for the text of a file.
func ParseAnchors(text string) ([]Anchor, error) {
	var rrs []dnsmsg.RR
	var err error
	switch {
	case strings.Contains(text, "<TrustAnchor"):
		rrs, err = xmlAnchors(text)
	case strings.Contains(text, "{"):
		rrs, err = bindAnchors(text)
	default:
		records, errs := zonefile.Parse(strings.NewReader("$TTL 0\n"+text), "anchor", ".", false)
		if len(errs) > 0 {
			return nil, errs[0]
		}
		for _, r := range records {
			rrs = append(rrs, r.RR)
		}
	}
	if err != nil {
		return nil, err
	}
	var out []Anchor
	at := map[string]int{}
	for _, rr := range rrs {
		zone := dnsmsg.LowerName(rr.Name)
		i, ok := at[zone]
		if !ok {
			i = len(out)
			at[zone] = i
			out = append(out, Anchor{Zone: zone})
		}
		switch rr.Type {
		case dnsmsg.TypeDS:
			out[i].DS = append(out[i].DS, rr.Data)
		case dnsmsg.TypeDNSKEY:
			k, err := dnssec.ParseKey(rr.Data)
			if err != nil {
				return nil, err
			}
			if !k.Revoked() {
				out[i].Keys = append(out[i].Keys, k)
			}
		default:
			return nil, fmt.Errorf("a trust anchor is a DS or a DNSKEY, not %s", dnsmsg.TypeName(rr.Type))
		}
	}
	for _, a := range out {
		if len(a.DS)+len(a.Keys) == 0 {
			return nil, fmt.Errorf("every key of %s is revoked", dnsmsg.Dotted(a.Zone))
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no trust anchor")
	}
	return out, nil
}

// bindAnchors reads "name initial-key|static-key|initial-ds|static-ds a b c "data";".
func bindAnchors(text string) ([]dnsmsg.RR, error) {
	_, body, _ := strings.Cut(uncomment(text), "{")
	body, _, _ = strings.Cut(body, "}")
	var out []dnsmsg.RR
	for _, stmt := range strings.Split(body, ";") {
		f := strings.Fields(strings.ReplaceAll(stmt, `"`, " "))
		if len(f) == 0 {
			continue
		}
		if len(f) < 6 {
			return nil, fmt.Errorf("cannot read the anchor %q", strings.TrimSpace(stmt))
		}
		typ := map[string]string{"initial-key": "DNSKEY", "static-key": "DNSKEY", "initial-ds": "DS", "static-ds": "DS"}[strings.ToLower(f[1])]
		if typ == "" {
			return nil, fmt.Errorf("unknown kind of anchor %q", f[1])
		}
		rr, err := zonefile.ParseRecord(fmt.Sprintf("%s 0 IN %s %s", f[0], typ, strings.Join(f[2:], " ")), ".", 0)
		if err != nil {
			return nil, err
		}
		out = append(out, rr)
	}
	return out, nil
}

// uncomment removes the three kinds of comments of BIND. Quoted text may take
// several lines, and the base64 in it may have "//".
func uncomment(text string) string {
	var out strings.Builder
	quoted := false
	for i := 0; i < len(text); i++ {
		rest := text[i:]
		switch {
		case rest[0] == '"':
			quoted = !quoted
		case quoted:
		case rest[0] == '#' || strings.HasPrefix(rest, "//"):
			end := strings.IndexByte(rest, '\n')
			if end < 0 {
				return out.String()
			}
			i += end
			rest = "\n"
		case strings.HasPrefix(rest, "/*"):
			end := strings.Index(rest[2:], "*/")
			if end < 0 {
				return out.String()
			}
			i += 2 + end + 1
			rest = " "
		}
		out.WriteByte(rest[0])
	}
	return out.String()
}

func xmlAnchors(text string) ([]dnsmsg.RR, error) {
	var doc struct {
		Zone    string
		Digests []struct {
			From       string `xml:"validFrom,attr"`
			Until      string `xml:"validUntil,attr"`
			KeyTag     uint16
			Algorithm  uint8
			DigestType uint8
			Digest     string
		} `xml:"KeyDigest"`
	}
	if err := xml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	var out []dnsmsg.RR
	for _, d := range doc.Digests {
		if t, err := time.Parse(time.RFC3339, d.Until); err == nil && time.Now().After(t) {
			continue
		}
		digest, err := hex.DecodeString(strings.TrimSpace(d.Digest))
		if err != nil {
			return nil, err
		}
		out = append(out, dnsmsg.RR{Name: dnsmsg.LowerName(strings.TrimSpace(doc.Zone)), Type: dnsmsg.TypeDS, Class: dnsmsg.ClassIN,
			Data: append([]byte{byte(d.KeyTag >> 8), byte(d.KeyTag), d.Algorithm, d.DigestType}, digest...)})
	}
	return out, nil
}
