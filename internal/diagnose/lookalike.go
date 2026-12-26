package diagnose

import (
	"sort"
	"strings"
	"unicode/utf8"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/report"
)

// Lookalike is a domain that people may take for another one.
type Lookalike struct {
	Domain    string   `json:"domain"`
	Shown     string   `json:"shown_as,omitempty"` // when it has letters outside ASCII
	Kind      string   `json:"kind"`
	Addresses []string `json:"addresses,omitempty"`
	Mail      []string `json:"mx,omitempty"`
	NS        []string `json:"ns,omitempty"`
}

// neighbours are the keys next to each other.
var neighbours = map[rune]string{'q': "wa", 'w': "qes", 'e': "wrd", 'r': "etf", 't': "ryg", 'y': "tuh", 'u': "yij", 'i': "uok", 'o': "ipl", 'p': "o",
	'a': "qsz", 's': "adw", 'd': "sfe", 'f': "dgr", 'g': "fht", 'h': "gjy", 'j': "hku", 'k': "jli", 'l': "ko", 'z': "xa", 'x': "zcs", 'c': "xvd", 'v': "cbf",
	'b': "vng", 'n': "bmh", 'm': "n", '1': "2", '2': "13", '3': "24", '4': "35", '5': "46", '6': "57", '7': "68", '8': "79", '9': "80", '0': "9"}

// similar are what is drawn almost the same.
var similar = map[rune][]string{'o': {"0", "ο"}, '0': {"o"}, 'l': {"1", "i"}, 'i': {"1", "l", "í"}, '1': {"l"}, 'e': {"3", "é", "е"}, 'a': {"4", "à", "а"},
	's': {"5", "ѕ"}, 'm': {"rn"}, 'w': {"vv"}, 'd': {"cl"}, 'g': {"q", "ɡ"}, 'c': {"с", "ç"}, 'p': {"р"}, 'n': {"ñ"}, 'u': {"ü", "v"}, 'b': {"6"}, 'x': {"х"}, 'y': {"у"}}

var otherTLDs = []string{"com", "net", "org", "co", "io", "app", "info", "biz", "online", "shop", "site", "xyz", "top", "store", "com.br", "net.br"}

// Variants makes the domains that look like one, most likely first.
func Variants(domain string) []Lookalike {
	domain = Registrable(domain)
	name, suffix, ok := strings.Cut(domain, ".")
	if !ok || !ascii(name) {
		return nil
	}
	seen := map[string]bool{domain: true}
	out := []Lookalike{}
	add := func(label, tld, kind string) {
		shown := ""
		if !ascii(label) {
			shown = label + "." + tld
			label = Punycode(label)
		}
		d := label + "." + tld
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' || strings.HasPrefix(label, "xn--") && shown == "" || seen[d] {
			return
		}
		seen[d] = true
		out = append(out, Lookalike{Domain: d, Shown: shown, Kind: kind})
	}
	for i := range name {
		for _, s := range similar[rune(name[i])] {
			add(name[:i]+s+name[i+1:], suffix, "looks the same")
		}
	}
	for i := range name {
		add(name[:i]+name[i+1:], suffix, "missing letter")
		if i+1 < len(name) {
			add(name[:i]+string(name[i+1])+string(name[i])+name[i+2:], suffix, "swapped letters")
		}
		add(name[:i]+string(name[i])+name[i:], suffix, "repeated letter")
	}
	for _, t := range otherTLDs {
		if t != suffix {
			add(name, t, "other ending")
		}
	}
	for i := range name {
		for _, k := range neighbours[rune(name[i])] {
			add(name[:i]+string(k)+name[i+1:], suffix, "wrong key")
		}
	}
	for i := 1; i < len(name); i++ {
		if name[i] != '-' && name[i-1] != '-' {
			add(name[:i]+"-"+name[i:], suffix, "hyphen")
		}
	}
	add(strings.ReplaceAll(name, "-", ""), suffix, "hyphen")
	for _, w := range []string{"login", "secure", "app", "pay", "mail", "suporte", "support", "online"} {
		add(name+"-"+w, suffix, "added word")
		add(name+w, suffix, "added word")
	}
	for i := range name { // a bit that changes in memory
		for bit := 0; bit < 7; bit++ {
			c := name[i] ^ 1<<bit
			if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' {
				add(name[:i]+string(c)+name[i+1:], suffix, "changed bit")
			}
		}
	}
	return out
}

func ascii(s string) bool {
	for _, c := range s {
		if c >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// Lookalikes returns those that are registered.
func Lookalikes(r *lookup.Resolver, domain string, max int) (*report.Report, []Lookalike) {
	domain = lookup.Host(dnsmsg.LowerName(domain))
	b := begin("lookalikes", "Lookalikes", domain)
	all := Variants(domain)
	tried := len(all)
	if len(all) > max {
		all = all[:max]
	}
	is := make([]bool, len(all))
	failed := make([]bool, len(all))
	pool.Run(len(all), 16, func(i int) {
		v := &all[i]
		ns := r.Get(v.Domain, dnsmsg.TypeNS)
		failed[i] = ns.Failed()
		if len(ns.Records) == 0 {
			return
		}
		is[i] = true
		for _, rec := range ns.Records {
			v.NS = append(v.NS, lookup.Host(lookup.Name(rec.Data, 0)))
		}
		addrs, _, _ := r.Addresses(v.Domain)
		for _, a := range addrs {
			v.Addresses = append(v.Addresses, a.String())
		}
		for _, rec := range r.Get(v.Domain, dnsmsg.TypeMX).Records {
			v.Mail = append(v.Mail, lookup.Host(lookup.Name(rec.Data, 2)))
		}
	})
	own := map[string]bool{}
	for _, rec := range r.Get(domain, dnsmsg.TypeNS).Records {
		own[lookup.Host(dnsmsg.LowerName(lookup.Name(rec.Data, 0)))] = true
	}
	out := []Lookalike{}
	mail, unknown := 0, 0
	for i, v := range all {
		if failed[i] {
			unknown++
		}
		if !is[i] {
			continue
		}
		if len(v.NS) > 0 && own[strings.ToLower(v.NS[0])] {
			v.Kind += "; same nameservers, probably of the same owner"
		} else if len(v.Mail) > 0 {
			mail++
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].Mail) > 0 && len(out[j].Mail) == 0 })
	ref := report.None("ICANN UDRP")
	st := info
	if mail > 0 {
		st = warn
	}
	b.add("lookalikes.registered", "Registered domains that look like it", domain, st, false, ref,
		"%d of the %d tried exist, %d of them with a mail server of someone else, from which they can write to people (%d variants in all; %d questions failed)", len(out), len(all), mail, tried, unknown)
	return b.end(), out
}

// Punycode writes a label in the form of the DNS (RFC 3492, RFC 5891), in lowercase
// but without the other normalisations of IDNA.
func Punycode(label string) string {
	if ascii(label) {
		return label
	}
	const base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
	in := []rune(strings.ToLower(label))
	out := []byte{}
	for _, c := range in {
		if c < utf8.RuneSelf {
			out = append(out, byte(c))
		}
	}
	h := len(out)
	basic := h
	if basic > 0 {
		out = append(out, '-')
	}
	n, delta, bias := rune(128), 0, 72
	digit := func(d int) byte {
		if d < 26 {
			return byte('a' + d)
		}
		return byte('0' + d - 26)
	}
	for h < len(in) {
		m := rune(utf8.MaxRune + 1)
		for _, c := range in {
			if c >= n && c < m {
				m = c
			}
		}
		delta += int(m-n) * (h + 1)
		n = m
		for _, c := range in {
			if c < n {
				delta++
			}
			if c != n {
				continue
			}
			q := delta
			for k := base; ; k += base {
				t := min(max(k-bias, tmin), tmax)
				if q < t {
					break
				}
				out = append(out, digit(t+(q-t)%(base-t)))
				q = (q - t) / (base - t)
			}
			out = append(out, digit(q))
			// The bias for the next letter.
			if h == basic {
				delta /= damp
			} else {
				delta /= 2
			}
			delta += delta / (h + 1)
			k := 0
			for delta > (base-tmin)*tmax/2 {
				delta /= base - tmin
				k += base
			}
			bias = k + (base-tmin+1)*delta/(delta+skew)
			delta = 0
			h++
		}
		delta++
		n++
	}
	return "xn--" + string(out)
}

// Unpunycode is the inverse of Punycode. A label that is not valid stays as it is.
func Unpunycode(label string) string {
	in, ok := strings.CutPrefix(strings.ToLower(label), "xn--")
	if !ok || !ascii(in) {
		return label
	}
	const base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
	out := []rune{}
	if i := strings.LastIndexByte(in, '-'); i >= 0 {
		out, in = []rune(in[:i]), in[i+1:]
	}
	n, at, bias := 128, 0, 72
	for len(in) > 0 {
		old, w := at, 1
		for k := base; ; k += base {
			if in == "" {
				return label
			}
			c := in[0]
			in = in[1:]
			d := 0
			switch {
			case c >= 'a' && c <= 'z':
				d = int(c - 'a')
			case c >= '0' && c <= '9':
				d = int(c-'0') + 26
			default:
				return label
			}
			at += d * w
			if at > 1<<24 {
				return label
			}
			t := min(max(k-bias, tmin), tmax)
			if d < t {
				break
			}
			w *= base - t
		}
		size := len(out) + 1
		delta := (at - old) / 2
		if old == 0 {
			delta = (at - old) / damp
		}
		delta += delta / size
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+skew)
		n += at / size
		at %= size
		if n > utf8.MaxRune {
			return label
		}
		out = append(out[:at], append([]rune{rune(n)}, out[at:]...)...)
		at++
	}
	return string(out)
}

// IDN writes a name with letters outside ASCII as the DNS has it, and back.
func IDN(name string) (wire, shown string) {
	a, u := []string{}, []string{}
	for _, l := range strings.Split(name, ".") {
		a, u = append(a, Punycode(l)), append(u, Unpunycode(l))
	}
	return strings.Join(a, "."), strings.Join(u, ".")
}
