package netinfo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"dnstoolkit/internal/client"
)

// Registration is what a registry says about a domain, a network or an autonomous
// system. Data of people is left out.
type Registration struct {
	Object       string            `json:"object"`
	Kind         string            `json:"kind"`
	Registered   bool              `json:"registered"`
	Handle       string            `json:"handle,omitempty"`
	Name         string            `json:"name,omitempty"`
	Range        string            `json:"range,omitempty"`
	Country      string            `json:"country,omitempty"`
	Status       []string          `json:"status,omitempty"`
	Events       map[string]string `json:"events,omitempty"`
	ExpiresIn    *int              `json:"expires_in_days,omitempty"`
	Nameservers  []string          `json:"nameservers,omitempty"`
	Signed       *bool             `json:"delegation_signed,omitempty"`
	DS           []string          `json:"ds,omitempty"`
	Registrar    string            `json:"registrar,omitempty"`
	Organisation string            `json:"organisation,omitempty"`
	Abuse        string            `json:"abuse_email,omitempty"`
	Source       string            `json:"source"`
}

type rdapEntity struct {
	Roles    []string     `json:"roles"`
	Handle   string       `json:"handle"`
	VCard    []any        `json:"vcardArray"`
	Entities []rdapEntity `json:"entities"`
}

type rdapObject struct {
	Class    string       `json:"objectClassName"`
	Handle   string       `json:"handle"`
	Name     string       `json:"name"`
	LDH      string       `json:"ldhName"`
	Start    string       `json:"startAddress"`
	End      string       `json:"endAddress"`
	StartAS  int64        `json:"startAutnum"`
	EndAS    int64        `json:"endAutnum"`
	Country  string       `json:"country"`
	Status   []string     `json:"status"`
	Entities []rdapEntity `json:"entities"`
	Events   []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Nameservers []struct {
		LDH string `json:"ldhName"`
	} `json:"nameservers"`
	SecureDNS *struct {
		Signed *bool `json:"delegationSigned"`
		DS     []struct {
			Tag       int    `json:"keyTag"`
			Algorithm int    `json:"algorithm"`
			Digest    string `json:"digest"`
			Type      int    `json:"digestType"`
		} `json:"dsData"`
	} `json:"secureDNS"`
	Links []struct {
		Rel  string `json:"rel"`
		Href string `json:"href"`
	} `json:"links"`
}

// RDAP asks about a domain ("domain"), an address or network ("ip") or an AS
// ("autnum"). One that nobody registered is not an error.
func (c *Client) RDAP(ctx context.Context, base, kind, object string) (*Registration, error) {
	path := kind + "/" + url.PathEscape(object)
	if kind == "ip" { // the length of a network is a segment of its own
		path = kind + "/" + object
	}
	address := strings.TrimSuffix(base, "/") + "/" + path
	out := &Registration{Object: object, Kind: kind, Source: base}
	var o rdapObject
	if err := c.json(ctx, address, &o); err != nil {
		if errors.Is(err, Status(404)) {
			return out, nil
		}
		return nil, err
	}
	out.Registered = true
	out.Handle, out.Name, out.Country, out.Status = client.Clean(o.Handle), client.Clean(o.Name), client.Clean(o.Country), clean(o.Status)
	if o.LDH != "" {
		out.Name = strings.ToLower(client.Clean(o.LDH))
	}
	if o.Start != "" {
		out.Range = client.Clean(o.Start + " - " + o.End)
	}
	if o.StartAS != 0 {
		out.Range = fmt.Sprintf("AS%d", o.StartAS)
		if o.EndAS > o.StartAS {
			out.Range += fmt.Sprintf(" - AS%d", o.EndAS)
		}
	}
	for _, e := range o.Events {
		if out.Events == nil {
			out.Events = map[string]string{}
		}
		out.Events[client.Clean(e.Action)] = client.Clean(e.Date)
		if t, err := time.Parse(time.RFC3339, e.Date); err == nil && e.Action == "expiration" {
			days := int(time.Until(t).Hours() / 24)
			out.ExpiresIn = &days
		}
	}
	for _, n := range o.Nameservers {
		out.Nameservers = append(out.Nameservers, strings.ToLower(client.Clean(n.LDH)))
	}
	if o.SecureDNS != nil {
		out.Signed = o.SecureDNS.Signed
		for _, d := range o.SecureDNS.DS {
			out.DS = append(out.DS, fmt.Sprintf("%d %d %d %s", d.Tag, d.Algorithm, d.Type, client.Clean(d.Digest)))
		}
	}
	for _, l := range o.Links {
		if l.Rel == "self" && strings.HasPrefix(l.Href, "http") {
			out.Source = client.Clean(l.Href)
		}
	}
	out.entities(o.Entities)
	return out, nil
}

func clean(list []string) []string {
	out := []string{}
	for _, s := range list {
		out = append(out, client.Clean(s))
	}
	return out
}

// entities takes from the contacts only the registrar, the organisation and the
// address for complaints.
func (r *Registration) entities(list []rdapEntity) {
	for _, e := range list {
		name, email, org := vcard(e.VCard)
		for _, role := range e.Roles {
			switch role {
			case "registrar":
				r.Registrar = client.Clean(first(name, org, e.Handle))
			case "registrant":
				r.Organisation = client.Clean(first(org, r.Organisation))
			case "abuse":
				r.Abuse = client.Clean(first(email, r.Abuse))
			}
		}
		r.entities(e.Entities)
	}
}

func first(list ...string) string {
	for _, s := range list {
		if s != "" {
			return s
		}
	}
	return ""
}

func vcard(v []any) (name, email, org string) {
	if len(v) < 2 {
		return
	}
	fields, _ := v[1].([]any)
	kind := ""
	for _, f := range fields {
		p, _ := f.([]any)
		if len(p) < 4 {
			continue
		}
		key, _ := p[0].(string)
		text, _ := p[3].(string)
		if list, ok := p[3].([]any); ok && len(list) > 0 {
			text, _ = list[0].(string)
		}
		switch key {
		case "fn":
			name = text
		case "email":
			email = text
		case "org":
			org = text
		case "kind":
			kind = text
		}
	}
	if org == "" && kind == "org" {
		org = name
	}
	return
}

// Whois asks the WHOIS servers, from that of IANA on, and returns the last text.
func (c *Client) Whois(ctx context.Context, start, object string) (server, text string, err error) {
	if strings.ContainsAny(object, "\r\n") || strings.HasPrefix(object, "-") || len(object) > 255 {
		return "", "", errors.New("that cannot be asked over WHOIS")
	}
	server = start
	for hop := 0; hop < 4; hop++ {
		reply, err := c.whois(ctx, server, object)
		if err != nil {
			if text != "" { // the one before had something
				return server, text + "\n(" + err.Error() + ")", nil
			}
			return server, "", err
		}
		text = reply
		next := ""
		for _, line := range strings.Split(reply, "\n") {
			k, v, ok := strings.Cut(line, ":")
			k = strings.ToLower(strings.TrimSpace(k))
			if v = strings.ToLower(strings.TrimSpace(v)); ok && v != "" && (k == "refer" || k == "whois" && next == "" || k == "referralserver") {
				next = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(v, "whois://"), "rwhois://"), "/")
			}
		}
		if next == "" || strings.ContainsAny(next, " /\t") {
			break
		}
		if _, _, err := net.SplitHostPort(next); err != nil {
			next = net.JoinHostPort(next, "43")
		}
		if !strings.HasSuffix(next, ":43") || next == server {
			break
		}
		server = next
	}
	return server, text, nil
}

func (c *Client) whois(ctx context.Context, server, object string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := c.Dial(ctx, "tcp", server)
	if err != nil {
		return "", fmt.Errorf("%s: %s", server, client.DescribeErr(err))
	}
	defer conn.Close()
	t, _ := ctx.Deadline()
	_ = conn.SetDeadline(t)
	if _, err := io.WriteString(conn, object+"\r\n"); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(conn, 64<<10))
	if err != nil && len(data) == 0 {
		return "", fmt.Errorf("%s: %s", server, client.DescribeErr(err))
	}
	return strings.ToValidUTF8(strings.ReplaceAll(string(data), "\r", ""), "?"), nil
}
