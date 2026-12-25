// Package atlas asks the probes of RIPE Atlas what their resolvers answer.
//
// It uses the REST API v2 (https://atlas.ripe.net/docs/apis/). A run creates at
// most one measurement, one-off, over a limited number of probes. The name goes to
// RIPE NCC and to the probes, and the measurement spends credits, so the caller has
// to ask the user first.
package atlas

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/version"
)

// Limits of a run. The service allows more.
const (
	MaxProbes = 50
	// Payload is the largest answer that the probes accept over UDP. They do not
	// ask again over TCP, so larger ones come truncated.
	Payload = 1232
	MaxWait = 15 * time.Minute

	maxBody    = 16 << 20
	maxReplies = 10000 // a measurement of others may have 1000 probes, with several resolvers each
)

// creditsPerResult is the price of a DNS result over UDP, 10 credits, doubled for a
// one-off measurement (https://atlas.ripe.net/docs/getting-started/credits.html).
const creditsPerResult = 20

// Cost estimates the credits of a measurement.
func Cost(probes int) int { return probes * creditsPerResult }

// KeyVariable is the environment variable with the API key.
const KeyVariable = "RIPE_ATLAS_API_KEY"

// API is the address of the service.
const API = "https://atlas.ripe.net/api/v2"

// Key is an API key. It has no way to be printed.
type Key struct{ secret string }

// String hides the key.
func (Key) String() string { return "(hidden)" }

// GoString hides the key from %#v too.
func (Key) GoString() string { return "(hidden)" }

// MarshalText hides the key from JSON.
func (Key) MarshalText() ([]byte, error) { return []byte("(hidden)"), nil }

// Empty reports whether there is no key.
func (k Key) Empty() bool { return k.secret == "" }

var keyForm = regexp.MustCompile(`^[A-Za-z0-9-]{16,128}$`)

// LoadKey reads the key from the file or, without one, from the environment. The
// errors never have what was read.
func LoadKey(file string) (Key, error) {
	from, text := "the variable "+KeyVariable, os.Getenv(KeyVariable)
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return Key{}, err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 4096))
		if err != nil {
			return Key{}, err
		}
		from, text = "the file "+file, string(data)
	}
	text = strings.TrimSpace(text)
	if text == "" && file == "" {
		return Key{}, nil
	}
	if !keyForm.MatchString(text) {
		return Key{}, fmt.Errorf("%s does not have a RIPE Atlas API key", from)
	}
	return Key{text}, nil
}

// Source is where to take probes from.
type Source struct {
	Type      string `json:"type"` // "region" or "countries"
	Value     string `json:"value"`
	Requested int    `json:"requested"`
}

// world has the regions that cover it: the service documents none for all of it.
var world = []string{"europe", "americas", "asia", "africa", "oceania"}

var regions = strings.Fields("africa northern_africa sub_saharan_africa eastern_africa middle_africa southern_africa western_africa " +
	"americas latin_america_and_caribbean caribbean central_america south_america northern_america antarctica " +
	"asia central_asia eastern_asia south_eastern_asia southern_asia western_asia " +
	"europe eastern_europe northern_europe southern_europe western_europe " +
	"oceania australia_and_new_zealand melanesia micronesia polynesia eu27 afrinic apnic arin lacnic ripencc")

var country = regexp.MustCompile(`^[A-Za-z]{2}$`)

// ParseSources divides the probes among the places: regions of RIPE Atlas or
// two-letter country codes. Without places, among the continents.
func ParseSources(list string, probes int) ([]Source, error) {
	if probes < 1 || probes > MaxProbes {
		return nil, fmt.Errorf("the probes must be between 1 and %d", MaxProbes)
	}
	var places []string
	for _, p := range strings.Split(list, ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" && !slices.Contains(places, p) {
			places = append(places, p)
		}
	}
	if len(places) == 0 {
		places = world[:min(probes, len(world))]
	}
	if len(places) > probes {
		return nil, fmt.Errorf("%d places for %d probes", len(places), probes)
	}
	var out []Source
	for i, p := range places {
		s := Source{Type: "region", Value: p, Requested: probes / len(places)}
		if i < probes%len(places) {
			s.Requested++
		}
		if country.MatchString(p) {
			s.Type, s.Value = "countries", strings.ToUpper(p)
		} else if !slices.Contains(regions, s.Value) {
			return nil, fmt.Errorf("unknown place %q: use a two-letter country code or a region of RIPE Atlas, such as europe or south_america", p)
		}
		out = append(out, s)
	}
	return out, nil
}

// Client talks to the service.
type Client struct {
	Key  Key
	Base string        // default API; another one in tests
	Poll time.Duration // between requests for results, default 10 s
}

// Error is a request that failed.
type Error struct {
	Status int // of HTTP; 0 when there was no answer
	Text   string
	After  time.Duration // from Retry-After
}

func (e *Error) Error() string {
	if e.Status == 0 {
		return "RIPE Atlas: " + e.Text
	}
	s := fmt.Sprintf("RIPE Atlas answered HTTP %d", e.Status)
	if e.Text != "" {
		s += ": " + e.Text
	}
	return s
}

// passing reports whether the same request may work later.
func (e *Error) passing() bool {
	return e.Status == 0 || e.Status == http.StatusTooManyRequests || e.Status >= 500
}

func (c *Client) do(ctx context.Context, method, path string, body, into any) error {
	base := c.Base
	if base == "" {
		base = API
	}
	var in io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		in = bytes.NewReader(data)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, base+path, in)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "dns-propagation/"+version.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if !c.Key.Empty() {
		req.Header.Set("Authorization", "Key "+c.Key.secret)
	}
	// The key is only for this address, so redirects are not followed.
	h := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := h.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return &Error{Text: c.clean(client.DescribeErr(err))}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return &Error{Text: c.clean(client.DescribeErr(err))}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &Error{Status: resp.StatusCode, Text: c.clean(reason(data))}
		if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
			e.After = time.Duration(min(n, 3600)) * time.Second
		}
		return e
	}
	if len(data) > maxBody {
		return errors.New("RIPE Atlas: the answer is too long")
	}
	if err := json.Unmarshal(data, into); err != nil {
		return errors.New("RIPE Atlas: the answer is not the JSON that was expected")
	}
	return nil
}

// clean makes a text of the service safe to show, without the key if it has it.
func (c *Client) clean(s string) string {
	if !c.Key.Empty() {
		s = strings.ReplaceAll(s, c.Key.secret, "(hidden)")
	}
	s = client.Clean(strings.ToValidUTF8(s, "?"))
	if r := []rune(s); len(r) > 500 {
		s = string(r[:500]) + "..."
	}
	return s
}

func reason(data []byte) string {
	var doc struct {
		Error struct {
			Detail string
			Errors []struct {
				Source struct{ Pointer string }
				Detail string
			}
		}
	}
	if json.Unmarshal(data, &doc) != nil {
		return ""
	}
	parts := []string{}
	if doc.Error.Detail != "" {
		parts = append(parts, doc.Error.Detail)
	}
	for _, e := range doc.Error.Errors {
		parts = append(parts, strings.TrimSpace(e.Source.Pointer+" "+e.Detail))
	}
	return strings.Join(parts, "; ")
}

type definition struct {
	Type        string `json:"type"`
	AF          int    `json:"af"`
	Description string `json:"description"`
	Class       string `json:"query_class"`
	QType       string `json:"query_type"`
	Name        string `json:"query_argument"`
	ProbesOwn   bool   `json:"use_probe_resolver"`
	RD          bool   `json:"set_rd_bit"`
	Protocol    string `json:"protocol"`
	Payload     int    `json:"udp_payload_size"`
	Wire        bool   `json:"include_abuf"`
	Public      bool   `json:"is_public"`
}

// maybe is for errors after which nobody knows if the credits were spent.
const maybe = "the measurement may have been created: look for it at https://atlas.ripe.net/measurements/ before repeating"

// Create starts a one-off measurement of what the probes' own resolvers answer, and
// returns its number.
func (c *Client) Create(ctx context.Context, q answer.Question, from []Source, public bool) (int, error) {
	total := 0
	for _, s := range from {
		total += s.Requested
	}
	if total < 1 || total > MaxProbes {
		return 0, fmt.Errorf("the probes must be between 1 and %d", MaxProbes)
	}
	if c.Key.Empty() {
		return 0, errors.New("creating a measurement needs an API key of RIPE Atlas")
	}
	name := strings.TrimSuffix(q.Name, ".")
	in := struct {
		Definitions []definition `json:"definitions"`
		Probes      []Source     `json:"probes"`
		OneOff      bool         `json:"is_oneoff"`
	}{[]definition{{Type: "dns", AF: 4, Description: "Propagation of " + name + " " + q.Type, Class: "IN", QType: q.Type, Name: name,
		ProbesOwn: true, RD: true, Protocol: "UDP", Payload: Payload, Wire: true, Public: public}}, from, true}
	var out struct{ Measurements []int }
	// Not repeated after an error: it might have been created, and be paid for twice.
	if err := c.do(ctx, http.MethodPost, "/measurements/", in, &out); err != nil {
		var e *Error
		if errors.As(err, &e) && e.Status >= 300 && e.Status < 500 {
			return 0, err
		}
		return 0, fmt.Errorf("%w; %s", err, maybe)
	}
	if len(out.Measurements) != 1 || out.Measurements[0] <= 0 {
		return 0, errors.New("RIPE Atlas: the answer does not have the number of the measurement; " + maybe)
	}
	return out.Measurements[0], nil
}

// Measurement is what the service says about one.
type Measurement struct {
	ID        int    `json:"id"`
	Type      string `json:"type"`
	Name      string `json:"query_argument"`
	QType     string `json:"query_type"`
	Class     string `json:"query_class"`
	OwnServer bool   `json:"use_probe_resolver"`
	Public    bool   `json:"is_public"`
	OneOff    bool   `json:"is_oneoff"`
	Start     int64  `json:"start_time"`
	Scheduled int    `json:"probes_scheduled"`
	All       bool   `json:"is_all_scheduled"`
	Status    struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
	} `json:"status"`
}

// ended reports whether no more results will come: every status after ongoing.
func (m Measurement) ended() bool { return m.Status.ID >= 4 }

// Get reads what the service says about a measurement.
func (c *Client) Get(ctx context.Context, id int) (Measurement, error) {
	var m Measurement
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("/measurements/%d/", id), nil, &m)
	return m, err
}

// Matches says why the measurement is not about what the resolvers of the probes
// answer to q, if it is not.
func (m Measurement) Matches(q answer.Question) error {
	switch {
	case m.Type != "dns":
		return fmt.Errorf("measurement %d is not of DNS", m.ID)
	case !m.OneOff:
		return fmt.Errorf("measurement %d is periodic: its results are of different times", m.ID)
	case !m.OwnServer:
		return fmt.Errorf("measurement %d asked a given server, not the resolvers of the probes", m.ID)
	case dnsmsg.LowerName(dnsmsg.Fqdn(m.Name)) != dnsmsg.LowerName(dnsmsg.Fqdn(q.Name)) || m.QType != q.Type || m.Class != "IN":
		return fmt.Errorf("measurement %d is about %s %s, not %s", m.ID, client.Clean(m.Name), client.Clean(m.QType), q)
	}
	return nil
}

// Reply is the answer that a probe got from one of its resolvers.
type Reply struct {
	Probe    int
	Country  string
	ASN      int
	Resolver string // may be an address of the network of the probe
	Answer   answer.Answer
}

type outcome struct {
	Dst    string `json:"dst_addr"`
	Result struct {
		RT   float64 `json:"rt"`
		Abuf string  `json:"abuf"`
	} `json:"result"`
	Error map[string]any `json:"error"`
}

// Results reads the results so far, by probe and resolver, and how many probes sent
// some.
func (c *Client) Results(ctx context.Context, id int, q answer.Question) (replies []Reply, probes int, err error) {
	var raw []struct {
		Probe int       `json:"prb_id"`
		Set   []outcome `json:"resultset"`
		outcome
	}
	if err := c.do(ctx, http.MethodGet, fmt.Sprintf("/measurements/%d/results/", id), nil, &raw); err != nil {
		return nil, 0, err
	}
	typ, _ := dnsmsg.TypeByName(q.Type)
	seen := map[int]bool{}
	for _, r := range raw {
		seen[r.Probe] = true
		set := r.Set
		if len(set) == 0 {
			set = []outcome{r.outcome}
		}
		for _, o := range set {
			if len(replies) >= maxReplies {
				return nil, 0, fmt.Errorf("RIPE Atlas: the measurement has more than %d results", maxReplies)
			}
			server := "resolver"
			if a, err := netip.ParseAddr(o.Dst); err == nil {
				server = a.WithZone("").String() // the zone may be any text
			}
			replies = append(replies, Reply{Probe: r.Probe, Resolver: server, Answer: c.read(o, q, typ)})
		}
	}
	sort.SliceStable(replies, func(i, j int) bool { return replies[i].Probe < replies[j].Probe })
	return replies, len(seen), nil
}

func (c *Client) read(o outcome, q answer.Question, typ uint16) answer.Answer {
	if len(o.Error) > 0 {
		var parts []string
		for k, v := range o.Error {
			if k == "timeout" {
				parts = append(parts, "the resolver did not answer the probe in time")
				continue
			}
			parts = append(parts, fmt.Sprintf("%s: %v", k, v))
		}
		sort.Strings(parts)
		return answer.Answer{Error: c.clean(strings.Join(parts, "; "))}
	}
	wire, err := base64.StdEncoding.DecodeString(o.Result.Abuf)
	if err != nil || len(wire) == 0 {
		return answer.Answer{Error: "the result has no DNS message"}
	}
	m, err := dnsmsg.Unpack(wire)
	switch {
	case err != nil:
		return answer.Answer{Error: "malformed DNS message: " + c.clean(err.Error())}
	case len(m.ResponseIssues(q.Name, typ)) > 0:
		return answer.Answer{Error: "invalid response: " + c.clean(strings.Join(m.ResponseIssues(q.Name, typ), "; "))}
	case m.TC():
		return answer.Answer{Error: "truncated answer"}
	}
	a := answer.FromMessage(m)
	a.LatencyMS = o.Result.RT
	return a
}

// Got is the results of a measurement, as far as they came.
type Got struct {
	Replies   []Reply
	Probes    int  // that sent something
	Scheduled int  // that the service chose, 0 if not known
	Ended     bool // no more results are to be expected
}

// Wait reads the results until every probe has sent one, the measurement ends or the
// time is over. What came so far is returned also with an error.
func (c *Client) Wait(ctx context.Context, id int, q answer.Question, limit time.Duration, progress func(got, of int)) (Got, error) {
	poll := c.Poll
	if poll <= 0 {
		poll = 10 * time.Second
	}
	deadline := time.Now().Add(limit)
	var got Got
	for {
		pause := poll
		err := c.look(ctx, id, q, &got)
		switch {
		case ctx.Err() != nil:
			return got, errors.New("interrupted")
		case err == nil && got.Ended:
			if len(got.Replies) == 0 {
				return got, errors.New("the measurement ended and no probe sent a result")
			}
			return got, nil
		case err == nil:
			if progress != nil {
				progress(got.Probes, got.Scheduled)
			}
		default:
			var e *Error
			if !errors.As(err, &e) || !e.passing() {
				return got, err
			}
			pause = max(poll*3, e.After)
		}
		left := time.Until(deadline)
		if left <= 0 {
			switch {
			case len(got.Replies) > 0:
				return got, nil
			case err != nil:
				return got, err
			}
			return got, errors.New("no probe sent a result in time")
		}
		select {
		case <-ctx.Done():
		case <-time.After(min(pause, left)):
		}
	}
}

func (c *Client) look(ctx context.Context, id int, q answer.Question, got *Got) error {
	m, err := c.Get(ctx, id)
	if err != nil {
		return err
	}
	if err := m.Matches(q); err != nil {
		return err
	}
	got.Scheduled = m.Scheduled
	replies, probes, err := c.Results(ctx, id, q)
	if err != nil {
		return err
	}
	got.Replies, got.Probes = replies, probes
	// The status is from before the results, so that none is missed.
	got.Ended = m.ended() || m.All && m.Scheduled > 0 && probes >= m.Scheduled
	return nil
}

// Places fills the country and network of the probes. It is only for the reader, so an
// error leaves them empty.
func (c *Client) Places(ctx context.Context, replies []Reply) {
	const perRequest = 200
	var ids []string
	for i, r := range replies {
		if i == 0 || replies[i-1].Probe != r.Probe {
			ids = append(ids, strconv.Itoa(r.Probe))
		}
	}
	for len(ids) > 0 {
		n := min(len(ids), perRequest)
		if !c.places(ctx, ids[:n], replies) {
			return
		}
		ids = ids[n:]
	}
}

func (c *Client) places(ctx context.Context, ids []string, replies []Reply) bool {
	var doc struct {
		Results []struct {
			ID      int    `json:"id"`
			Country string `json:"country_code"`
			ASN     int    `json:"asn_v4"`
		}
	}
	if c.do(ctx, http.MethodGet, "/probes/?page_size=500&id__in="+strings.Join(ids, ","), nil, &doc) != nil {
		return false
	}
	for _, p := range doc.Results {
		for i := range replies {
			if replies[i].Probe == p.ID && (p.Country == "" || country.MatchString(p.Country)) {
				replies[i].Country, replies[i].ASN = p.Country, p.ASN
			}
		}
	}
	return true
}
