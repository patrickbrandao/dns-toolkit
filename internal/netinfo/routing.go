package netinfo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/client"
)

// Route is who announces an address.
type Route struct {
	Address   string   `json:"address"`
	Announced bool     `json:"announced"`
	Prefix    string   `json:"prefix,omitempty"`
	ASNs      []string `json:"as,omitempty"`
	Holder    string   `json:"holder,omitempty"`
	Country   string   `json:"country,omitempty"`
	RPKI      string   `json:"rpki,omitempty"` // valid, invalid…, unknown
	Source    string   `json:"source"`
}

// Route asks RIPEstat, and Team Cymru when that fails.
func (c *Client) Route(ctx context.Context, base string, a netip.Addr) (*Route, error) {
	a = a.Unmap()
	r := &Route{Address: a.String(), Source: "RIPEstat"}
	if !Public(a) {
		return nil, fmt.Errorf("%s is not an address of the Internet", a)
	}
	var v struct {
		Status string `json:"status"`
		Data   struct {
			Announced bool   `json:"announced"`
			Resource  string `json:"resource"`
			ASNs      []struct {
				ASN    int64  `json:"asn"`
				Holder string `json:"holder"`
			} `json:"asns"`
		} `json:"data"`
	}
	base = strings.TrimSuffix(base, "/") + "/data/"
	err := c.json(ctx, base+"prefix-overview/data.json?resource="+url.QueryEscape(a.String()), &v)
	if err == nil && v.Status != "ok" {
		err = errors.New("RIPEstat did not answer the question")
	}
	if err != nil {
		if cr, cerr := c.cymru(ctx, a); cerr == nil {
			return cr, nil
		}
		return nil, err
	}
	r.Announced = v.Data.Announced
	if !r.Announced {
		return r, nil
	}
	r.Prefix = client.Clean(v.Data.Resource)
	holders := []string{}
	for _, x := range v.Data.ASNs {
		r.ASNs = append(r.ASNs, fmt.Sprintf("AS%d", x.ASN))
		holders = append(holders, client.Clean(x.Holder))
	}
	r.Holder = strings.Join(holders, "; ")
	if len(v.Data.ASNs) > 0 {
		var p struct {
			Data struct {
				Status string `json:"status"`
			} `json:"data"`
		}
		if err := c.json(ctx, fmt.Sprintf("%srpki-validation/data.json?resource=%d&prefix=%s", base, v.Data.ASNs[0].ASN, url.QueryEscape(r.Prefix)), &p); err == nil {
			r.RPKI = client.Clean(p.Data.Status)
		}
	}
	return r, nil
}

// cymru asks origin.asn.cymru.com, which answers over the DNS.
func (c *Client) cymru(ctx context.Context, a netip.Addr) (*Route, error) {
	if c.Lookup == nil {
		return nil, errors.New("no resolver")
	}
	labels := []string{}
	zone := "origin.asn.cymru.com"
	if a.Is4() {
		for _, b := range a.As4() {
			labels = append([]string{fmt.Sprint(b)}, labels...)
		}
	} else {
		zone = "origin6.asn.cymru.com"
		for _, ch := range strings.ReplaceAll(a.StringExpanded(), ":", "") {
			labels = append([]string{string(ch)}, labels...)
		}
	}
	list, err := c.Lookup(ctx, strings.Join(labels, ".")+"."+zone)
	if err != nil {
		return nil, err
	}
	r := &Route{Address: a.String(), Source: "Team Cymru"}
	for _, t := range list {
		f := strings.Split(t, "|")
		if len(f) < 3 {
			continue
		}
		r.Announced, r.Prefix, r.Country = true, client.Clean(strings.TrimSpace(f[1])), client.Clean(strings.TrimSpace(f[2]))
		for _, as := range strings.Fields(f[0]) {
			r.ASNs = append(r.ASNs, "AS"+client.Clean(as))
			if names, err := c.Lookup(ctx, "AS"+as+".asn.cymru.com"); err == nil && r.Holder == "" {
				for _, n := range names {
					if g := strings.Split(n, "|"); len(g) == 5 {
						r.Holder = client.Clean(strings.TrimSpace(g[4]))
					}
				}
			}
		}
		break
	}
	return r, nil
}

// Certificate is one from the logs of certificate transparency.
type Certificate struct {
	Names  []string `json:"names"`
	Issuer string   `json:"issuer"`
	From   string   `json:"not_before"`
	To     string   `json:"not_after"`
}

// Certificates returns those that are valid for a domain and below it, the newest
// first, from crt.sh or, when it fails, from Cert Spotter.
func (c *Client) Certificates(ctx context.Context, base, domain string) (list []Certificate, source string, err error) {
	var v []struct {
		Issuer string `json:"issuer_name"`
		Names  string `json:"name_value"`
		From   string `json:"not_before"`
		To     string `json:"not_after"`
	}
	err = c.json(ctx, strings.TrimSuffix(base, "/")+"/json?q="+url.QueryEscape(domain)+"&exclude=expired&deduplicate=Y", &v)
	if err == nil {
		for _, x := range v {
			list = append(list, Certificate{clean(strings.Fields(x.Names)), client.Clean(x.Issuer), client.Clean(x.From), client.Clean(x.To)})
		}
		source = base
	} else {
		var s []struct {
			Names  []string `json:"dns_names"`
			Issuer struct {
				Name string `json:"name"`
			} `json:"issuer"`
			From string `json:"not_before"`
			To   string `json:"not_after"`
		}
		if err2 := c.json(ctx, CertSpotter+"/v1/issuances?domain="+url.QueryEscape(domain)+"&include_subdomains=true&expand=dns_names&expand=issuer", &s); err2 != nil {
			return nil, "", fmt.Errorf("%w; and the other source: %v", err, err2)
		}
		for _, x := range s {
			list = append(list, Certificate{clean(x.Names), client.Clean(x.Issuer.Name), client.Clean(x.From), client.Clean(x.To)})
		}
		source, err = CertSpotter, nil
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].From > list[j].From })
	return list, source, nil
}

// CertSpotter is the second source of certificates.
var CertSpotter = "https://api.certspotter.com"

// Seen is the answer that a probe of Globalping got.
type Seen struct {
	Where    string   `json:"where"`
	Network  string   `json:"network"`
	Resolver string   `json:"resolver,omitempty"`
	Rcode    string   `json:"rcode"`
	Answers  []string `json:"answers"`
	TTL      int      `json:"ttl,omitempty"`
	MS       float64  `json:"ms"`
}

// GlobalQuery is a measurement of Globalping.
type GlobalQuery struct {
	Name, Type, Resolver, Protocol string
	From                           []string
	Probes                         int
}

// Global asks probes around the world for a name.
func (c *Client) Global(ctx context.Context, base string, q GlobalQuery) ([]Seen, error) {
	type m = map[string]any
	places := []m{}
	for _, f := range q.From {
		places = append(places, m{"magic": f})
	}
	if len(places) == 0 {
		places = append(places, m{"magic": "world"})
	}
	opt := m{"query": m{"type": q.Type}}
	if q.Resolver != "" {
		opt["resolver"] = q.Resolver
	}
	if q.Protocol != "" {
		opt["protocol"] = strings.ToUpper(q.Protocol)
	}
	body, err := json.Marshal(m{"type": "dns", "target": q.Name, "limit": q.Probes, "locations": places, "measurementOptions": opt})
	if err != nil {
		return nil, err
	}
	base = strings.TrimSuffix(base, "/") + "/v1/measurements"
	data, _, err := c.do(ctx, http.MethodPost, base, string(body), 1<<20, 0)
	if err != nil {
		var e struct {
			Error struct {
				Message string            `json:"message"`
				Params  map[string]string `json:"params"`
			} `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error.Message != "" {
			for _, p := range e.Error.Params {
				e.Error.Message += "; " + p
			}
			return nil, fmt.Errorf("Globalping: %s", client.Clean(e.Error.Message))
		}
		return nil, err
	}
	var made struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(data, &made) != nil || made.ID == "" {
		return nil, errors.New("Globalping did not start the measurement")
	}
	var v struct {
		Status  string `json:"status"`
		Results []struct {
			Probe struct {
				Country string `json:"country"`
				City    string `json:"city"`
				ASN     int64  `json:"asn"`
				Network string `json:"network"`
			} `json:"probe"`
			Result struct {
				Status  string `json:"status"`
				Rcode   string `json:"statusCodeName"`
				Answers []struct {
					Type  string `json:"type"`
					TTL   int    `json:"ttl"`
					Value string `json:"value"`
				} `json:"answers"`
				Timings struct {
					Total float64 `json:"total"`
				} `json:"timings"`
				Resolver string `json:"resolver"`
			} `json:"result"`
		} `json:"results"`
	}
	for i := 0; i < 40; i++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
		if err := c.json(ctx, base+"/"+url.PathEscape(made.ID), &v); err != nil {
			return nil, err
		}
		if v.Status != "in-progress" {
			break
		}
	}
	out := []Seen{}
	for _, r := range v.Results {
		s := Seen{Where: client.Clean(r.Probe.City + ", " + r.Probe.Country), Network: client.Clean(fmt.Sprintf("AS%d %s", r.Probe.ASN, r.Probe.Network)),
			Resolver: client.Clean(r.Result.Resolver), Rcode: client.Clean(r.Result.Rcode), Answers: []string{}, MS: r.Result.Timings.Total}
		if r.Result.Status != "finished" || s.Rcode == "" {
			s.Rcode = "no answer"
		}
		for _, a := range r.Result.Answers {
			if a.Type == "RRSIG" {
				continue
			}
			s.Answers = append(s.Answers, client.Clean(a.Type+" "+a.Value))
			if s.TTL == 0 || a.TTL < s.TTL {
				s.TTL = a.TTL
			}
		}
		sort.Strings(s.Answers)
		out = append(out, s)
	}
	return out, nil
}
