// Package tsig signs and verifies messages with a shared key (RFC 8945).
package tsig

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"os"
	"regexp"
	"strings"
	"time"

	"dnstoolkit/internal/dnsmsg"
)

const fudge = 300

var algorithms = map[string]struct {
	wire string
	hash func() hash.Hash
}{
	"hmac-md5":    {"hmac-md5.sig-alg.reg.int", md5.New},
	"hmac-sha1":   {"hmac-sha1", sha1.New},
	"hmac-sha224": {"hmac-sha224", sha256.New224},
	"hmac-sha256": {"hmac-sha256", sha256.New},
	"hmac-sha384": {"hmac-sha384", sha512.New384},
	"hmac-sha512": {"hmac-sha512", sha512.New},
}

// Key is a shared secret.
type Key struct {
	Name      string
	Algorithm string // hmac-sha256 and the like
	Secret    []byte
}

func newKey(algorithm, name, secret string) (*Key, error) {
	algorithm = strings.ToLower(strings.TrimSuffix(algorithm, "."))
	if algorithm == "hmac-md5.sig-alg.reg.int" {
		algorithm = "hmac-md5"
	}
	if _, ok := algorithms[algorithm]; !ok {
		return nil, fmt.Errorf("unknown TSIG algorithm %q", algorithm)
	}
	name, err := dnsmsg.SanitizeName(name)
	if err != nil {
		return nil, fmt.Errorf("TSIG key name: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(secret)
	if err != nil || len(raw) == 0 {
		return nil, errors.New("the TSIG secret is not valid base64")
	}
	return &Key{dnsmsg.LowerName(name), algorithm, raw}, nil
}

// ParseKey reads "[algorithm:]name:secret", as dig's -y does. The algorithm
// defaults to hmac-sha256.
func ParseKey(s string) (*Key, error) {
	f := strings.Split(s, ":")
	switch len(f) {
	case 2:
		return newKey("hmac-sha256", f[0], f[1])
	case 3:
		return newKey(f[0], f[1], f[2])
	}
	return nil, errors.New("a TSIG key is [algorithm:]name:secret")
}

var (
	bindKey    = regexp.MustCompile(`(?s)key\s+"?([^"\s{]+)"?\s*\{(.*?)\}`)
	bindAlg    = regexp.MustCompile(`algorithm\s+"?([^"\s;]+)"?\s*;`)
	bindSecret = regexp.MustCompile(`secret\s+"?([^"\s;]+)"?\s*;`)
)

// LoadKey reads a key file as written by tsig-keygen, or with one line in the
// form ParseKey accepts.
func LoadKey(path string) (*Key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if m := bindKey.FindSubmatch(data); m != nil {
		alg, secret := bindAlg.FindSubmatch(m[2]), bindSecret.FindSubmatch(m[2])
		if alg == nil || secret == nil {
			return nil, fmt.Errorf("%s: the key has no algorithm or no secret", path)
		}
		return newKey(string(alg[1]), string(m[1]), string(secret[1]))
	}
	k, err := ParseKey(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// Load takes the key from a file or, without one, from text; both empty means
// no key.
func Load(text, file string) (*Key, error) {
	switch {
	case text != "" && file != "":
		return nil, errors.New("give the TSIG key as text or in a file, not both")
	case file != "":
		return LoadKey(file)
	case text != "":
		return ParseKey(text)
	}
	return nil, nil
}

func (k *Key) sum(parts ...[]byte) []byte {
	h := hmac.New(algorithms[k.Algorithm].hash, k.Secret)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func withLength(mac []byte) []byte {
	if mac == nil {
		return nil
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(mac))), mac...)
}

func timers(t uint64, fudge uint16) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(t>>32))
	b = binary.BigEndian.AppendUint32(b, uint32(t))
	return binary.BigEndian.AppendUint16(b, fudge)
}

// variables is the part of the digest that names the key (RFC 8945 section 4.3.3).
func (k *Key) variables(timers []byte, code uint16, other []byte) []byte {
	b, _ := dnsmsg.EncodeName(nil, k.Name)
	b = append(b, 0, 255, 0, 0, 0, 0) // class ANY, TTL 0
	b, _ = dnsmsg.EncodeName(b, algorithms[k.Algorithm].wire)
	b = append(b, timers...)
	b = binary.BigEndian.AppendUint16(b, code)
	b = binary.BigEndian.AppendUint16(b, uint16(len(other)))
	return append(b, other...)
}

// Sign appends a TSIG record to a packed message and returns the MAC, which is
// needed to verify the answer. request is the MAC of the query when signing an
// answer, and nil otherwise.
func (k *Key) Sign(msg, request []byte, now time.Time) (signed, mac []byte) {
	return k.sign(msg, request, now, 0)
}

func (k *Key) sign(msg, request []byte, now time.Time, code uint16) (signed, mac []byte) {
	t := timers(uint64(now.Unix()), fudge)
	mac = k.sum(withLength(request), msg, k.variables(t, code, nil))
	rdata, _ := dnsmsg.EncodeName(nil, algorithms[k.Algorithm].wire)
	rdata = append(rdata, t...)
	rdata = append(rdata, withLength(mac)...)
	rdata = append(rdata, msg[:2]...) // original ID
	rdata = binary.BigEndian.AppendUint16(rdata, code)
	rdata = append(rdata, 0, 0)

	out := append([]byte(nil), msg...)
	binary.BigEndian.PutUint16(out[10:], binary.BigEndian.Uint16(out[10:])+1)
	out, _ = dnsmsg.EncodeName(out, k.Name)
	out = append(out, 0, 250, 0, 255, 0, 0, 0, 0)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	return append(out, rdata...), mac
}

// ErrUnsigned means that a message that should be signed is not.
var ErrUnsigned = errors.New("the answer is not signed with TSIG")

// Verifier checks the messages that answer a signed query; there are several
// in a zone transfer (RFC 8945 section 5.3.1).
type Verifier struct {
	Key     *Key
	prior   []byte
	first   bool
	pending []byte
	skipped int
}

// NewVerifier starts with the MAC of the query.
func NewVerifier(k *Key, requestMAC []byte) *Verifier {
	return &Verifier{Key: k, prior: requestMAC, first: true}
}

// Check verifies the next message. In a transfer, messages after the first may
// come unsigned, but Finish must be called at the end.
func (v *Verifier) Check(m *dnsmsg.Message, now time.Time) error {
	raw := m.Wire
	var rr dnsmsg.RR
	if n := len(m.Additionals); n > 0 {
		rr = m.Additionals[n-1]
	}
	if rr.Type != dnsmsg.TypeTSIG {
		if v.first {
			return ErrUnsigned
		}
		if v.skipped++; v.skipped > 99 {
			return errors.New("too many messages without a TSIG (RFC 8945 section 5.3.1)")
		}
		v.pending = append(v.pending, raw...)
		return nil
	}
	alg, off, err := dnsmsg.DecodeName(rr.Data, 0)
	if err != nil || len(rr.Data) < off+10 {
		return errors.New("malformed TSIG")
	}
	d := rr.Data[off:]
	t, size := d[:8], int(binary.BigEndian.Uint16(d[8:]))
	if len(d) < 10+size+6 {
		return errors.New("malformed TSIG")
	}
	mac, rest := d[10:10+size], d[10+size:]
	code, other := binary.BigEndian.Uint16(rest[2:]), rest[6:]
	if !dnsmsg.EqualName(rr.Name, v.Key.Name) || !dnsmsg.EqualName(alg, algorithms[v.Key.Algorithm].wire) {
		return fmt.Errorf("the answer is signed with key %s (%s), not %s", rr.Name, alg, v.Key.Name)
	}
	if code != 0 && size == 0 {
		return fmt.Errorf("the server rejected the TSIG: %s", ErrorName(int(code)))
	}
	msg := append([]byte(nil), raw[:rr.Offset]...)
	copy(msg, rest[:2])
	binary.BigEndian.PutUint16(msg[10:], uint16(len(m.Additionals)-1))
	tail := t
	if v.first {
		tail = v.Key.variables(t, code, other)
	}
	if want := v.Key.sum(withLength(v.prior), v.pending, msg, tail); !hmac.Equal(want, mac) {
		return errors.New("the TSIG of the answer does not match")
	}
	v.first, v.prior, v.pending, v.skipped = false, append([]byte(nil), mac...), nil, 0
	if code != 0 {
		return fmt.Errorf("the server rejected the TSIG: %s", ErrorName(int(code)))
	}
	signed := int64(binary.BigEndian.Uint16(t))<<32 | int64(binary.BigEndian.Uint32(t[2:]))
	if diff := now.Unix() - signed; diff > fudge || diff < -fudge {
		return fmt.Errorf("the TSIG was made %d seconds away from this computer's clock", diff)
	}
	return nil
}

// Finish reports whether the last message was signed.
func (v *Verifier) Finish() error {
	if v.skipped > 0 {
		return errors.New("the last message of the transfer is not signed")
	}
	return nil
}

// ErrorName names a TSIG error, where 16 is BADSIG and not BADVERS.
func ErrorName(code int) string {
	if code == dnsmsg.RcodeBadSig {
		return "BADSIG"
	}
	return dnsmsg.RcodeName(code)
}

// Server is the server side, for the mock: it checks a query and signs the
// answer. ok is false when the query is not signed with the key.
func (k *Key) Server(req *dnsmsg.Message, now time.Time) (sign func([]byte) []byte, ok bool) {
	v := &Verifier{Key: k, first: true}
	if v.Check(req, now) != nil {
		return nil, false
	}
	return func(resp []byte) []byte { out, _ := k.Sign(resp, v.prior, now); return out }, true
}
