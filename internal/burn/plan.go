package burn

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/tsig"
)

// Profiles define built-in recursive resolver stress scenarios.
const (
	ProfileClassic       = "classic"
	ProfileWaterTorture  = "water-torture"
	ProfileCacheHit      = "cache-hit"
	ProfileCacheMiss     = "cache-miss"
	ProfileNXDomainStorm = "nxdomain-storm"
	ProfileAmpHeavy      = "amp-heavy"
	ProfileDNSSECCPU     = "dnssec-cpu"
	ProfileMixedChaos    = "mixed-chaos"
)

// Profiles is the ordered list of supported stress profiles.
var Profiles = []string{
	ProfileClassic,
	ProfileWaterTorture,
	ProfileCacheHit,
	ProfileCacheMiss,
	ProfileNXDomainStorm,
	ProfileAmpHeavy,
	ProfileDNSSECCPU,
	ProfileMixedChaos,
}

// AllTypes is the 16-type queryable record set used by -types ALL / -all-types.
var AllTypes = []string{
	"A", "AAAA", "NS", "CNAME", "SOA", "PTR", "MX", "TXT",
	"SRV", "NAPTR", "CAA", "DS", "DNSKEY", "SVCB", "HTTPS", "ANY",
}

// LegacyAllTypes is the exact 16-type sequence from patrickbrandao/dns-stress
// (including meta-types OPT, TKEY, TSIG, MAILB) for testing resolver handling
// of legacy and meta QTYPEs.
var LegacyAllTypes = []string{
	"A", "NS", "CNAME", "SOA", "PTR", "MX", "TXT", "SIG",
	"AAAA", "SRV", "NAPTR", "OPT", "TKEY", "TSIG", "MAILB", "ANY",
}

// Random label alphabets.
const (
	RandAlnum   = "alnum"
	RandAlpha   = "alpha"
	RandHex     = "hex"
	RandNumeric = "numeric"
)

var alphabets = map[string]string{
	RandAlnum:   "abcdefghijklmnopqrstuvwxyz0123456789",
	RandAlpha:   "abcdefghijklmnopqrstuvwxyz",
	RandHex:     "0123456789abcdef",
	RandNumeric: "0123456789",
}

// Limits for input plans so malformed lists fail fast before sending.
const (
	MaxEntries  = 1_000_000
	MaxPrefixes = 10_000
	MaxWorkers  = 1024
	MaxSockets  = 64
	MaxPadBytes = 2048
)

// Entry is one base domain name with its pre-encoded wire QNAME and QTYPEs.
type Entry struct {
	Name    string   // lowercase FQDN with trailing dot
	Wire    []byte   // pre-encoded DNS labels including terminating 0x00
	Types   []uint16 // QTYPEs for this entry
	WireLen int      // len(Wire)
}

// Prefix is a pre-encoded host prefix (without trailing root 0x00).
type Prefix struct {
	Name string
	Wire []byte // labels without terminating 0x00
}

// Plan holds the compiled workload for zero-allocation packet generation.
type Plan struct {
	Entries      []Entry
	Prefixes     []Prefix // empty means no prefix expansion; [""] + ["www"] when WWW without prefix-file
	HasPrefixes  bool
	WWW          bool
	Types        []string // display list of default types
	DefaultTypes []uint16
	Profile      string
	RandomSubLen int
	RandomDepth  int
	RandomMode   string
	CaseRand     bool
	Zipf         float64
	ShardIndex   int // 1-based, 0 means unsharded
	ShardTotal   int
	NoEDNS       bool
	EDNSSize     uint16
	DO           bool
	CD           bool
	Recursive    bool
	Cookie       bool
	PayloadPad   int
	Key          *tsig.Key
	DoH          bool

	zipfCDF    []float64
	cycleLen   uint64
	cycleOver  bool
	baseNames  int
	totalNames int      // before sharding
	ampTypes   []uint16 // nil: the ones of each name
	chaosTypes []uint16
	explicit   map[string]bool // flags given by the user
}

// PlanSummary describes the compiled workload for text and JSON output.
type PlanSummary struct {
	Profile           string   `json:"profile"`
	BaseNames         int      `json:"base_names"`
	TotalInputNames   int      `json:"total_input_names,omitempty"`
	Shard             string   `json:"shard,omitempty"`
	Prefixes          int      `json:"prefixes"`
	WWW               bool     `json:"www,omitempty"`
	Types             []string `json:"types"`
	QuestionsPerCycle uint64   `json:"questions_per_cycle,omitempty"`
	RandomSubLen      int      `json:"random_sub_len,omitempty"`
	RandomDepth       int      `json:"random_depth,omitempty"`
	RandomMode        string   `json:"random_mode,omitempty"`
	CaseRand          bool     `json:"case_rand,omitempty"`
	Zipf              float64  `json:"zipf,omitempty"`
	EDNS              bool     `json:"edns"`
	EDNSSize          uint16   `json:"edns_size,omitempty"`
	DO                bool     `json:"dnssec_do,omitempty"`
	CD                bool     `json:"checking_disabled,omitempty"`
	Cookie            bool     `json:"edns_cookie,omitempty"`
	PayloadPad        int      `json:"payload_pad,omitempty"`
	Recursive         bool     `json:"recursive"`
	Count             uint64   `json:"count,omitempty"`
	Wave              string   `json:"wave,omitempty"`
	NoRecv            bool     `json:"no_recv,omitempty"`
	Workers           int      `json:"workers"`
	Sockets           int      `json:"sockets"`
}

// ParseTypes parses a comma-separated list of DNS types, expanding ALL and LEGACY.
func ParseTypes(spec string) ([]uint16, []string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		spec = "A"
	}
	parts := strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	if len(parts) == 0 {
		return nil, nil, errors.New("no record types given")
	}
	seen := make(map[uint16]bool, len(parts))
	var codes []uint16
	var names []string
	add := func(tok string) error {
		up := strings.ToUpper(strings.TrimSpace(tok))
		if up == "" {
			return nil
		}
		switch up {
		case "ALL":
			for _, t := range AllTypes {
				code, _ := dnsmsg.TypeByName(t)
				if !seen[code] {
					seen[code] = true
					codes = append(codes, code)
					names = append(names, t)
				}
			}
			return nil
		case "LEGACY", "LEGACY-ALL":
			for _, t := range LegacyAllTypes {
				code, _ := dnsmsg.TypeByName(t)
				if !seen[code] {
					seen[code] = true
					codes = append(codes, code)
					names = append(names, t)
				}
			}
			return nil
		}
		code, ok := dnsmsg.TypeByName(up)
		if !ok {
			return fmt.Errorf("unknown record type %q", tok)
		}
		if !seen[code] {
			seen[code] = true
			codes = append(codes, code)
			names = append(names, dnsmsg.TypeName(code))
		}
		return nil
	}
	for _, p := range parts {
		if err := add(p); err != nil {
			return nil, nil, err
		}
	}
	if len(codes) == 0 {
		return nil, nil, errors.New("no record types given")
	}
	return codes, names, nil
}

// ParseShard parses "index/total" (1-based, e.g. "1/4"). Empty returns 0, 0, nil.
func ParseShard(spec string) (int, int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, 0, nil
	}
	a, b, ok := strings.Cut(spec, "/")
	if !ok {
		return 0, 0, fmt.Errorf("invalid -shard %q: expected index/total (e.g. 1/4)", spec)
	}
	idx, err1 := strconv.Atoi(strings.TrimSpace(a))
	tot, err2 := strconv.Atoi(strings.TrimSpace(b))
	if err1 != nil || err2 != nil || tot < 1 || idx < 1 || idx > tot {
		return 0, 0, fmt.Errorf("invalid -shard %q: index must be between 1 and total", spec)
	}
	return idx, tot, nil
}

// ParseEntries reads domain lines (optional per-line types) and pre-encodes wire names.
func ParseEntries(lines []string, defaultTypes []uint16) ([]Entry, error) {
	if len(defaultTypes) == 0 {
		return nil, errors.New("no default record types")
	}
	entries := make([]Entry, 0, min(len(lines), 1024))
	indexByName := make(map[string]int, min(len(lines), 1024))

	for lineNo, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r\n")
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' })
		if len(fields) == 0 {
			continue
		}
		sanitized, err := dnsmsg.SanitizeName(fields[0])
		if err != nil {
			return nil, fmt.Errorf("line %d: invalid name %q: %w", lineNo+1, fields[0], err)
		}
		fqdn := strings.ToLower(dnsmsg.Fqdn(sanitized))
		var types []uint16
		if len(fields) == 1 {
			types = defaultTypes
		} else {
			spec := strings.Join(fields[1:], ",")
			tCodes, _, err := ParseTypes(spec)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo+1, err)
			}
			types = tCodes
		}

		if existingIdx, ok := indexByName[fqdn]; ok {
			// Merge any additional types for the same name without duplicating.
			e := &entries[existingIdx]
			if len(fields) > 1 {
				merged := append([]uint16(nil), e.Types...)
				for _, t := range types {
					if !containsU16(merged, t) {
						merged = append(merged, t)
					}
				}
				e.Types = merged
			}
			continue
		}
		if len(entries) >= MaxEntries {
			return nil, fmt.Errorf("too many domain names (maximum %d)", MaxEntries)
		}
		wire, err := dnsmsg.EncodeName(nil, fqdn)
		if err != nil {
			return nil, fmt.Errorf("line %d: invalid name %q: %w", lineNo+1, fields[0], err)
		}
		indexByName[fqdn] = len(entries)
		entries = append(entries, Entry{
			Name:    fqdn,
			Wire:    wire,
			Types:   types,
			WireLen: len(wire),
		})
	}
	if len(entries) == 0 {
		return nil, errors.New("no domain names to query")
	}
	return entries, nil
}

// ParsePrefixes parses prefix lines (one per line, # comments ignored) into
// pre-encoded DNS label sequences without the trailing root zero byte.
func ParsePrefixes(lines []string) ([]Prefix, error) {
	seen := make(map[string]bool)
	var out []Prefix
	for lineNo, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r\n")
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		line = strings.Trim(line, ".")
		if line == "" {
			return nil, fmt.Errorf("prefix line %d: empty prefix", lineNo+1)
		}
		sanitized, err := dnsmsg.SanitizeName(line)
		if err != nil {
			return nil, fmt.Errorf("prefix line %d: invalid prefix %q: %w", lineNo+1, line, err)
		}
		clean := strings.ToLower(strings.TrimSuffix(sanitized, "."))
		if seen[clean] {
			continue
		}
		if len(out) >= MaxPrefixes {
			return nil, fmt.Errorf("too many prefixes (maximum %d)", MaxPrefixes)
		}
		wire, err := dnsmsg.EncodeName(nil, clean)
		if err != nil {
			return nil, fmt.Errorf("prefix line %d: invalid prefix %q: %w", lineNo+1, line, err)
		}
		// Strip the terminating root zero byte so prefix wire can be concatenated before domain wire.
		if len(wire) > 0 && wire[len(wire)-1] == 0 {
			wire = wire[:len(wire)-1]
		}
		seen[clean] = true
		out = append(out, Prefix{Name: clean, Wire: wire})
	}
	return out, nil
}

func containsU16(s []uint16, v uint16) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// ApplyProfile applies built-in profile defaults to fields that were not
// explicitly overridden by the user via CLI flags.
func (p *Plan) ApplyProfile(explicit map[string]bool) error {
	if p.Profile == "" {
		p.Profile = ProfileClassic
	}
	p.explicit = explicit
	setIf := func(flag string, fn func()) {
		if !explicit[flag] {
			fn()
		}
	}
	// Without EDNS there is no DO: -noedns wins over what the profile wants.
	setDO := func() {
		setIf("dnssec", func() { p.DO = !p.NoEDNS })
	}
	switch p.Profile {
	case ProfileClassic:
		// Pure dns-stress / custom workload defaults.
	case ProfileWaterTorture:
		setIf("random-sub", func() { p.RandomSubLen = 12 })
		setIf("random-depth", func() { p.RandomDepth = 1 })
		setIf("random-mode", func() { p.RandomMode = RandAlnum })
	case ProfileCacheHit:
		// Minimal overhead for raw PPS / socket queue / RRL stress, unless
		// something that needs EDNS was asked for.
		setIf("noedns", func() {
			p.NoEDNS = !p.DO && !p.Cookie && p.PayloadPad == 0 && !explicit["edns-size"]
		})
	case ProfileCacheMiss:
		setIf("random-sub", func() { p.RandomSubLen = 8 })
		setIf("random-depth", func() { p.RandomDepth = 3 })
		setIf("random-mode", func() { p.RandomMode = RandAlnum })
		setIf("types", func() {
			codes, names, _ := ParseTypes("A,AAAA,TXT,MX,NS,SOA,SRV,CAA")
			p.DefaultTypes, p.Types = codes, names
		})
	case ProfileNXDomainStorm:
		setIf("random-sub", func() { p.RandomSubLen = 16 })
		setIf("random-depth", func() { p.RandomDepth = 2 })
		setIf("random-mode", func() { p.RandomMode = RandHex })
	case ProfileAmpHeavy:
		setIf("edns-size", func() { p.EDNSSize = 4096 })
		setDO()
		setIf("types", func() {
			codes, names, _ := ParseTypes("ANY,TXT,DNSKEY,RRSIG,MX,NS,SOA")
			p.DefaultTypes, p.Types = codes, names
		})
	case ProfileDNSSECCPU:
		setDO()
		setIf("edns-size", func() { p.EDNSSize = 1232 })
		setIf("random-sub", func() { p.RandomSubLen = 8 })
		setIf("random-depth", func() { p.RandomDepth = 1 })
		setIf("types", func() {
			codes, names, _ := ParseTypes("A,AAAA,TXT,DNSKEY,DS")
			p.DefaultTypes, p.Types = codes, names
		})
	case ProfileMixedChaos:
		setIf("random-sub", func() { p.RandomSubLen = 10 })
		setIf("random-depth", func() { p.RandomDepth = 1 })
		setIf("zipf", func() { p.Zipf = 1.1 })
		setIf("edns-size", func() { p.EDNSSize = 1232 })
		setDO()
	default:
		return fmt.Errorf("unknown profile %q (available: %s)", p.Profile, strings.Join(Profiles, ", "))
	}
	return nil
}

// Compile validates the plan, applies sharding, builds prefix lists, validates
// combined wire lengths (RFC 1035 max 255 octets), and precomputes Zipf CDF.
func (p *Plan) Compile() error {
	if len(p.Entries) == 0 {
		return errors.New("no domain names to query")
	}
	if p.RandomMode == "" {
		p.RandomMode = RandAlnum
	}
	if _, ok := alphabets[p.RandomMode]; !ok {
		return fmt.Errorf("unknown -random-mode %q (use alnum, alpha, hex or numeric)", p.RandomMode)
	}
	if p.RandomSubLen < 0 || p.RandomSubLen > 63 {
		return errors.New("-random-sub must be between 0 and 63")
	}
	if p.RandomDepth == 0 {
		p.RandomDepth = 1
	}
	if p.RandomDepth < 1 || p.RandomDepth > 10 {
		return errors.New("-random-depth must be between 1 and 10")
	}
	if p.NoEDNS && (p.DO || p.Cookie || p.PayloadPad > 0) {
		return errors.New("-dnssec, -cookie and -payload-pad require EDNS (cannot be combined with -noedns)")
	}
	if p.EDNSSize == 0 {
		p.EDNSSize = 1232
	}
	if p.EDNSSize < 512 {
		return errors.New("-edns-size must be at least 512")
	}
	if p.PayloadPad < 0 || p.PayloadPad > MaxPadBytes {
		return fmt.Errorf("-payload-pad must be between 0 and %d", MaxPadBytes)
	}
	if p.Zipf < 0 || math.IsNaN(p.Zipf) || math.IsInf(p.Zipf, 0) {
		return errors.New("-zipf must be >= 0")
	}

	p.totalNames = len(p.Entries)

	// Apply container sharding if requested.
	if p.ShardTotal > 0 {
		if p.ShardIndex < 1 || p.ShardIndex > p.ShardTotal {
			return fmt.Errorf("invalid shard %d/%d", p.ShardIndex, p.ShardTotal)
		}
		var sliced []Entry
		for i, e := range p.Entries {
			if (i % p.ShardTotal) == (p.ShardIndex - 1) {
				sliced = append(sliced, e)
			}
		}
		if len(sliced) == 0 {
			return fmt.Errorf("shard %d/%d received 0 domain names (only %d total names)", p.ShardIndex, p.ShardTotal, p.totalNames)
		}
		p.Entries = sliced
	}
	p.baseNames = len(p.Entries)

	// Assemble effective prefix expansion list.
	// Rule:
	//  - Without prefix-file/-prefix:
	//      - !WWW: single empty prefix (base name only)
	//      - WWW:  ["", "www"] (base name AND www.<name>)
	//  - With prefix-file/-prefix:
	//      - prefixes as given; if WWW is also set, append "www" if not already present.
	wwwWire := []byte{3, 'w', 'w', 'w'}
	if len(p.Prefixes) == 0 {
		p.HasPrefixes = false
		if p.WWW {
			p.Prefixes = []Prefix{{Name: "", Wire: nil}, {Name: "www", Wire: wwwWire}}
		} else {
			p.Prefixes = []Prefix{{Name: "", Wire: nil}}
		}
	} else {
		p.HasPrefixes = true
		if p.WWW {
			foundWWW := false
			for _, pr := range p.Prefixes {
				if pr.Name == "www" {
					foundWWW = true
					break
				}
			}
			if !foundWWW {
				p.Prefixes = append(p.Prefixes, Prefix{Name: "www", Wire: wwwWire})
			}
		}
	}

	// Validate maximum combined wire length (RFC 1035: <= 255 wire bytes).
	randOverhead := 0
	if p.RandomSubLen > 0 {
		randOverhead = p.RandomDepth * (1 + p.RandomSubLen)
	}
	maxPrefixWire := 0
	for _, pr := range p.Prefixes {
		if len(pr.Wire) > maxPrefixWire {
			maxPrefixWire = len(pr.Wire)
		}
	}
	for _, e := range p.Entries {
		if randOverhead+maxPrefixWire+e.WireLen > 255 {
			return fmt.Errorf("combined name for %q exceeds RFC 1035 limit of 255 wire bytes (%d bytes with prefix/random labels)",
				strings.TrimSuffix(e.Name, "."), randOverhead+maxPrefixWire+e.WireLen)
		}
	}

	// Compute deterministic cycle length (checking uint64 overflow).
	prefCount := uint64(len(p.Prefixes))
	var cycle uint64
	for _, e := range p.Entries {
		n := uint64(len(e.Types))
		if prefCount > 0 && n > math.MaxUint64/prefCount {
			p.cycleOver = true
			cycle = 0
			break
		}
		prod := prefCount * n
		if cycle > math.MaxUint64-prod {
			p.cycleOver = true
			cycle = 0
			break
		}
		cycle += prod
	}
	p.cycleLen = cycle

	// Precompute Zipf CDF if requested (only meaningful with > 1 entry).
	if p.Zipf > 0 && len(p.Entries) > 1 {
		cdf := make([]float64, len(p.Entries))
		var sum float64
		for i := range p.Entries {
			sum += 1.0 / math.Pow(float64(i+1), p.Zipf)
			cdf[i] = sum
		}
		for i := range cdf {
			cdf[i] /= sum
		}
		cdf[len(cdf)-1] = 1.0
		p.zipfCDF = cdf
	}

	if p.explicit["types"] {
		return nil
	}
	p.ampTypes = []uint16{dnsmsg.TypeANY, dnsmsg.TypeTXT, dnsmsg.TypeDNSKEY, dnsmsg.TypeMX, dnsmsg.TypeNS}
	p.chaosTypes = []uint16{dnsmsg.TypeA, dnsmsg.TypeAAAA, dnsmsg.TypeTXT, dnsmsg.TypeMX, dnsmsg.TypeNS, dnsmsg.TypeSOA, dnsmsg.TypeSRV, dnsmsg.TypeCAA}
	return nil
}

// Summary returns a structured PlanSummary for reporting.
func (p *Plan) Summary(cfg Config) PlanSummary {
	prefCount := 0
	if p.HasPrefixes {
		prefCount = len(p.Prefixes)
	}
	shard := ""
	if p.ShardTotal > 0 {
		shard = fmt.Sprintf("%d/%d", p.ShardIndex, p.ShardTotal)
	}
	totalIn := 0
	if p.ShardTotal > 0 {
		totalIn = p.totalNames
	}
	var ednsSize uint16
	if !p.NoEDNS {
		ednsSize = p.EDNSSize
	}
	return PlanSummary{
		Profile:           p.Profile,
		BaseNames:         p.baseNames,
		TotalInputNames:   totalIn,
		Shard:             shard,
		Prefixes:          prefCount,
		WWW:               p.WWW,
		Types:             p.Types,
		QuestionsPerCycle: p.cycleLen,
		RandomSubLen:      p.RandomSubLen,
		RandomDepth:       p.RandomDepth,
		RandomMode:        p.RandomMode,
		CaseRand:          p.CaseRand,
		Zipf:              p.Zipf,
		EDNS:              !p.NoEDNS,
		EDNSSize:          ednsSize,
		DO:                p.DO,
		CD:                p.CD,
		Cookie:            p.Cookie,
		PayloadPad:        p.PayloadPad,
		Recursive:         p.Recursive,
		Count:             cfg.Count,
		Wave:              cfg.Wave,
		NoRecv:            cfg.NoRecv,
		Workers:           cfg.Workers,
		Sockets:           cfg.Sockets,
	}
}

// fastRNG is a worker-local xorshift64* generator: zero locks, zero allocs.
type fastRNG struct {
	state uint64
}

func newFastRNG(seed uint64) fastRNG {
	if seed == 0 {
		var b [8]byte
		_, _ = rand.Read(b[:])
		seed = binary.LittleEndian.Uint64(b[:])
		if seed == 0 {
			seed = uint64(time.Now().UnixNano()) ^ 0x9e3779b97f4a7c15
		}
	}
	return fastRNG{state: seed}
}

func (r *fastRNG) next() uint64 {
	x := r.state
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	r.state = x
	return x * 0x2545F4914F6CDD1D
}

func (r *fastRNG) float64() float64 {
	return float64(r.next()>>11) * (1.0 / (1 << 53))
}

// workerGen builds wire-format DNS packets directly into a caller-provided
// reusable buffer with zero heap allocations on the UDP/TCP/DoT hot path.
type workerGen struct {
	plan     *Plan
	rng      fastRNG
	alphabet string
	// deterministic cursor for cycling
	entryIdx  int
	entryStep int
	prefixIdx int
	typeIdx   int
	flags     uint16
	optFixed  []byte // pre-encoded OPT RR when cookie is disabled
}

// newWorkerGen makes the generator of one worker, from 0 to workers-1. Each one
// takes the names that are workers apart, so that they do not all ask for the
// same ones at about the same time.
func newWorkerGen(p *Plan, seed uint64, worker, workers int) *workerGen {
	var flags uint16
	if p.Recursive {
		flags |= dnsmsg.FlagRD
	}
	if p.CD {
		flags |= dnsmsg.FlagCD
	}
	g := &workerGen{
		plan:     p,
		rng:      newFastRNG(seed),
		alphabet: alphabets[p.RandomMode],
		flags:    flags,
	}
	if len(p.Entries) > 0 {
		g.entryIdx = worker % len(p.Entries)
		g.entryStep = workers % len(p.Entries)
	}
	if !p.NoEDNS && !p.Cookie {
		g.optFixed = encodeOPT(p.EDNSSize, p.DO, false, 0, p.PayloadPad)
	}
	return g
}

// encodeOPT encodes an RFC 6891 OPT pseudo-RR (11 bytes header + options).
func encodeOPT(udpSize uint16, do bool, withCookie bool, cookie uint64, padBytes int) []byte {
	optLen := 0
	if withCookie {
		optLen += 4 + 8 // code(2) + len(2) + 8-byte client cookie
	}
	if padBytes > 0 {
		optLen += 4 + padBytes
	}
	buf := make([]byte, 11+optLen)
	buf[0] = 0 // root name "."
	binary.BigEndian.PutUint16(buf[1:3], dnsmsg.TypeOPT)
	binary.BigEndian.PutUint16(buf[3:5], udpSize)
	// TTL: extRcode(0), version(0), DO bit(0x8000)
	if do {
		buf[7] = 0x80
	}
	binary.BigEndian.PutUint16(buf[9:11], uint16(optLen))
	off := 11
	if withCookie {
		binary.BigEndian.PutUint16(buf[off:off+2], dnsmsg.EDNSOptionCookie)
		binary.BigEndian.PutUint16(buf[off+2:off+4], 8)
		binary.BigEndian.PutUint64(buf[off+4:off+12], cookie)
		off += 12
	}
	if padBytes > 0 {
		binary.BigEndian.PutUint16(buf[off:off+2], dnsmsg.EDNSOptionPadding)
		binary.BigEndian.PutUint16(buf[off+2:off+4], uint16(padBytes))
		// padding bytes are already zero (RFC 7830)
	}
	return buf
}

// writeOPT writes an OPT RR directly into dst, returning the new length.
func writeOPT(dst []byte, udpSize uint16, do bool, withCookie bool, cookie uint64, padBytes int) int {
	optLen := 0
	if withCookie {
		optLen += 12
	}
	if padBytes > 0 {
		optLen += 4 + padBytes
	}
	off := len(dst)
	dst = dst[:off+11+optLen]
	dst[off] = 0
	dst[off+1] = byte(dnsmsg.TypeOPT >> 8)
	dst[off+2] = byte(dnsmsg.TypeOPT)
	dst[off+3] = byte(udpSize >> 8)
	dst[off+4] = byte(udpSize)
	dst[off+5] = 0
	dst[off+6] = 0
	if do {
		dst[off+7] = 0x80
	} else {
		dst[off+7] = 0
	}
	dst[off+8] = 0
	dst[off+9] = byte(optLen >> 8)
	dst[off+10] = byte(optLen)
	off += 11
	if withCookie {
		dst[off] = byte(dnsmsg.EDNSOptionCookie >> 8)
		dst[off+1] = byte(dnsmsg.EDNSOptionCookie)
		dst[off+2] = 0
		dst[off+3] = 8
		binary.BigEndian.PutUint64(dst[off+4:off+12], cookie)
		off += 12
	}
	if padBytes > 0 {
		dst[off] = byte(dnsmsg.EDNSOptionPadding >> 8)
		dst[off+1] = byte(dnsmsg.EDNSOptionPadding)
		dst[off+2] = byte(padBytes >> 8)
		dst[off+3] = byte(padBytes)
		clear(dst[off+4 : off+4+padBytes])
		off += 4 + padBytes
	}
	return off
}

// nextPacket writes the next DNS query packet into buf (which must have
// capacity >= 512 + PayloadPad + 128) using the caller-provided txID, and
// returns the packed slice, its QTYPE, and optional TSIG MAC.
func (g *workerGen) nextPacket(buf []byte, txID uint16) (pkt []byte, qtype uint16, mac []byte) {
	p := g.plan

	var entry *Entry
	var prefix []byte
	addRandom := p.RandomSubLen > 0
	randLen := p.RandomSubLen
	randDepth := p.RandomDepth
	caseRand := p.CaseRand
	useEDNS := !p.NoEDNS
	ednsSize := p.EDNSSize
	doFlag := p.DO

	if p.Profile == ProfileMixedChaos {
		// Realistic mixed attack:
		//  0..39: hot cache-hit (Zipf)
		// 40..79: water-torture random subdomain cache-miss
		// 80..89: amp-heavy (EDNS 4096, DO=1, ANY/TXT/DNSKEY/MX/NS)
		// 90..99: 0x20 case-randomized varied QTYPEs
		roll := g.rng.next() % 100
		entry = g.pickEntry(roll < 40)
		if len(p.Prefixes) > 0 {
			prefix = p.Prefixes[int(g.rng.next()%uint64(len(p.Prefixes)))].Wire
		}
		switch {
		case roll < 40:
			addRandom = false
			qtype = g.pickType(nil, entry)
		case roll < 80:
			qtype = g.pickType(p.chaosTypes, entry)
		case roll < 90:
			addRandom = false
			if !p.explicit["edns-size"] {
				ednsSize = 4096
			}
			doFlag = p.DO || !p.explicit["dnssec"]
			qtype = g.pickType(p.ampTypes, entry)
		default:
			addRandom = false
			caseRand = p.CaseRand || !p.explicit["case-rand"]
			qtype = g.pickType(p.chaosTypes, entry)
		}
	} else {
		if p.zipfCDF != nil {
			// Each packet may be for another name, with its own list of types,
			// so a cursor cannot be kept between packets.
			entry = g.pickEntry(true)
			prefix = p.Prefixes[int(g.rng.next()%uint64(len(p.Prefixes)))].Wire
			qtype = entry.Types[int(g.rng.next()%uint64(len(entry.Types)))]
		} else {
			entry = &p.Entries[g.entryIdx]
			prefix = p.Prefixes[g.prefixIdx].Wire
			qtype = entry.Types[g.typeIdx]
			// Advance cursor: types -> prefixes -> entries (matches dns-stress order)
			g.typeIdx++
			if g.typeIdx >= len(entry.Types) {
				g.typeIdx = 0
				g.prefixIdx++
				if g.prefixIdx >= len(p.Prefixes) {
					g.prefixIdx = 0
					g.entryIdx += g.entryStep
					if g.entryIdx >= len(p.Entries) {
						g.entryIdx -= len(p.Entries)
					}
				}
			}
		}
	}

	// Write 12-byte DNS header directly.
	id := txID
	if p.DoH && p.Key == nil {
		id = 0 // RFC 8484 §4.1
	}
	buf = buf[:12]
	buf[0] = byte(id >> 8)
	buf[1] = byte(id)
	buf[2] = byte(g.flags >> 8)
	buf[3] = byte(g.flags)
	buf[4] = 0
	buf[5] = 1 // QDCOUNT = 1
	buf[6] = 0
	buf[7] = 0 // ANCOUNT = 0
	buf[8] = 0
	buf[9] = 0 // NSCOUNT = 0
	buf[10] = 0
	if useEDNS {
		buf[11] = 1 // ARCOUNT = 1
	} else {
		buf[11] = 0
	}

	off := 12
	qnameStart := off

	// 1. Optional random subdomain labels (zero-alloc in-place).
	if addRandom && randLen > 0 {
		alpha := g.alphabet
		alen := uint64(len(alpha))
		for d := 0; d < randDepth; d++ {
			buf = buf[:off+1+randLen]
			buf[off] = byte(randLen)
			off++
			var rnd uint64
			rem := 0
			for j := 0; j < randLen; j++ {
				if rem == 0 {
					rnd = g.rng.next()
					rem = 10 // safe for base <= 36 (36^10 < 2^52)
				}
				buf[off] = alpha[rnd%alen]
				rnd /= alen
				rem--
				off++
			}
		}
	}

	// 2. Optional prefix wire labels.
	if len(prefix) > 0 {
		buf = buf[:off+len(prefix)]
		copy(buf[off:], prefix)
		off += len(prefix)
	}

	// 3. Pre-encoded base domain wire labels (including root 0x00).
	buf = buf[:off+len(entry.Wire)]
	copy(buf[off:], entry.Wire)
	off += len(entry.Wire)

	// 4. Optional 0x20 bit case randomization (only touches ASCII letters inside labels).
	if caseRand {
		var mask uint64
		bitsLeft := 0
		pos := qnameStart
		for pos < off {
			llen := int(buf[pos])
			pos++
			if llen == 0 {
				break
			}
			for j := 0; j < llen && pos < off; j++ {
				c := buf[pos]
				if c >= 'a' && c <= 'z' {
					if bitsLeft == 0 {
						mask = g.rng.next()
						bitsLeft = 64
					}
					if mask&1 != 0 {
						buf[pos] = c - 32 // uppercase
					}
					mask >>= 1
					bitsLeft--
				}
				pos++
			}
		}
	}

	// 5. QTYPE and QCLASS (IN = 1).
	buf = buf[:off+4]
	buf[off] = byte(qtype >> 8)
	buf[off+1] = byte(qtype)
	buf[off+2] = 0
	buf[off+3] = 1
	off += 4

	// 6. Optional EDNS0 OPT pseudo-record.
	if useEDNS {
		if g.optFixed != nil && ednsSize == p.EDNSSize && doFlag == p.DO && !p.Cookie {
			buf = buf[:off+len(g.optFixed)]
			copy(buf[off:], g.optFixed)
			off += len(g.optFixed)
		} else {
			var ck uint64
			if p.Cookie {
				ck = g.rng.next()
			}
			off = writeOPT(buf[:off], ednsSize, doFlag, p.Cookie, ck, p.PayloadPad)
			buf = buf[:off]
		}
	}

	pkt = buf[:off]

	// 7. Optional TSIG signature.
	if p.Key != nil {
		pkt, mac = p.Key.Sign(pkt, nil, time.Now())
	}
	return pkt, qtype, mac
}

// pickType takes one of types, or of the ones of the entry when there is none.
func (g *workerGen) pickType(types []uint16, entry *Entry) uint16 {
	if types == nil {
		types = entry.Types
	}
	return types[int(g.rng.next()%uint64(len(types)))]
}

func (g *workerGen) pickEntry(useZipf bool) *Entry {
	p := g.plan
	if len(p.Entries) == 1 {
		return &p.Entries[0]
	}
	if useZipf && p.zipfCDF != nil {
		u := g.rng.float64()
		idx := sort.SearchFloat64s(p.zipfCDF, u)
		if idx >= len(p.Entries) {
			idx = len(p.Entries) - 1
		}
		return &p.Entries[idx]
	}
	return &p.Entries[int(g.rng.next()%uint64(len(p.Entries)))]
}
