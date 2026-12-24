package keys

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/zonefile"
)

// File is a public key file (K*.key) with the times that BIND and other
// signers write in its comments. Private keys are never read.
type File struct {
	Path string
	Zone string
	TTL  uint32
	Key  dnssec.Key
	// Zero when the file does not say.
	Publish, Activate, Revoke, Inactive, Delete time.Time
}

// State is what the key is for at t, as in "active" or "published".
func (f File) State(t time.Time) string {
	past := func(x time.Time) bool { return !x.IsZero() && !t.Before(x) }
	switch {
	case past(f.Delete):
		return "deleted"
	case past(f.Revoke):
		return "revoked"
	case past(f.Inactive):
		return "retired"
	case past(f.Activate):
		return "active"
	case past(f.Publish):
		return "published"
	case f.Publish.IsZero() && f.Activate.IsZero():
		return "without dates"
	}
	return "future"
}

// signs reports whether the key signs at t. A key without dates always does.
func (f File) signs(t time.Time) bool {
	s := f.State(t)
	return s == "active" || s == "without dates"
}

// ReadFile reads the DNSKEY records of a file, which may be a K*.key, a DNSKEY
// set or a whole zone.
func ReadFile(path string) ([]File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	records, errs := zonefile.Parse(strings.NewReader("$TTL 86400\n"+string(data)), path, ".", false)
	if len(errs) > 0 {
		errs[0].Line--
		return nil, errs[0]
	}
	times := map[string]time.Time{}
	for _, line := range strings.Split(string(data), "\n") {
		name, value, ok := strings.Cut(strings.TrimLeft(line, "; "), ":")
		if !ok || !strings.HasPrefix(strings.TrimSpace(line), ";") {
			continue
		}
		f := strings.Fields(value)
		if len(f) == 0 {
			continue
		}
		if t, err := time.Parse("20060102150405", f[0]); err == nil {
			times[strings.ToLower(strings.TrimSpace(name))] = t
		}
	}
	var out []File
	for _, r := range records {
		if r.Type != dnsmsg.TypeDNSKEY && r.Type != dnsmsg.TypeCDNSKEY {
			continue
		}
		k, err := dnssec.ParseKey(r.Data)
		if err != nil {
			return nil, err
		}
		out = append(out, File{Path: path, Zone: dnsmsg.LowerName(r.Name), TTL: r.TTL, Key: k, Publish: times["publish"], Activate: times["activate"],
			Revoke: times["revoke"], Inactive: times["inactive"], Delete: times["delete"]})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no DNSKEY", path)
	}
	return out, nil
}

// ReadDir reads the K*.key files of a zone in dir.
func ReadDir(dir, zone string) ([]File, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "K*.key"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	var out []File
	for _, p := range paths {
		files, err := ReadFile(p)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if dnsmsg.EqualName(f.Zone, zone) {
				out = append(out, f)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New(dir + " has no K*.key files of " + dnsmsg.Dotted(zone))
	}
	return out, nil
}

// coverage checks the key files. published is nil when DNS was not asked.
func (c *run) coverage(published []dnssec.Key) {
	files := c.cfg.Files
	if len(files) == 0 {
		return
	}
	now, end := c.cfg.Now, c.cfg.Now.Add(c.cfg.Period)
	type role struct {
		alg uint8
		sep bool
	}
	roles := map[role][]File{}
	for _, f := range files {
		roles[role{f.Key.Algorithm, f.Key.SEP()}] = append(roles[role{f.Key.Algorithm, f.Key.SEP()}], f)
	}
	var order []role
	for r := range roles {
		order = append(order, r)
	}
	sort.Slice(order, func(i, j int) bool {
		return order[i].alg < order[j].alg || order[i].alg == order[j].alg && order[i].sep && !order[j].sep
	})
	for _, r := range order {
		name := dnsmsg.AlgorithmName(r.alg) + " " + map[bool]string{true: "KSK", false: "ZSK"}[r.sep]
		if len(roles[role{r.alg, !r.sep}]) == 0 {
			name = dnsmsg.AlgorithmName(r.alg) + ", one key for everything"
		}
		// Whether a key signs only changes at these moments.
		moments := []time.Time{now}
		for _, f := range roles[r] {
			for _, t := range []time.Time{f.Activate, f.Inactive, f.Revoke, f.Delete} {
				if t.After(now) && t.Before(end) {
					moments = append(moments, t)
				}
			}
		}
		sort.Slice(moments, func(i, j int) bool { return moments[i].Before(moments[j]) })
		var gaps []string
		var open time.Time
		for _, t := range append(moments, end) {
			covered := false
			for _, f := range roles[r] {
				covered = covered || f.signs(t)
			}
			switch {
			case !covered && open.IsZero():
				open = t
			case covered && !open.IsZero():
				gaps = append(gaps, fmt.Sprintf("from %s to %s", open.Format(time.RFC3339), t.Format(time.RFC3339)))
				open = time.Time{}
			}
		}
		if !open.IsZero() && open.Before(end) {
			gaps = append(gaps, "from "+open.Format(time.RFC3339)+" on")
		}
		if len(gaps) > 0 {
			c.add(chkCovered, name, report.StatusFail, "no active key %s", strings.Join(gaps, "; "))
		} else {
			c.add(chkCovered, name, report.StatusPass, "%s, until %s", plural(len(roles[r]), "key", "keys"), end.UTC().Format("2006-01-02"))
		}
	}
	for _, f := range files {
		if f.Activate.Before(now) || f.Publish.IsZero() {
			continue
		}
		ttl := time.Duration(f.TTL) * time.Second
		if early := f.Activate.Sub(f.Publish); early < ttl && len(files) > 1 {
			c.add(chkPrepublish, f.Key.String(), report.StatusWarn, "published %s before it signs, less than its TTL (%s): resolvers may not know it yet", early, ttl)
		} else {
			c.add(chkPrepublish, f.Key.String(), report.StatusPass, "published %s before", early)
		}
	}
	if c.cfg.Ask == nil {
		return
	}
	var faults []string
	for _, f := range files {
		in := false
		for _, k := range published {
			in = in || string(k.Public) == string(f.Key.Public) && k.Algorithm == f.Key.Algorithm
		}
		switch s := f.State(now); {
		case !in && (s == "active" || s == "published" || s == "retired" || s == "revoked"):
			faults = append(faults, fmt.Sprintf("%s is %s but the zone does not have it", f.Key, s))
		case in && (s == "deleted" || s == "future"):
			faults = append(faults, fmt.Sprintf("%s is %s but the zone has it", f.Key, s))
		}
	}
	for _, k := range published {
		known := false
		for _, f := range files {
			known = known || string(k.Public) == string(f.Key.Public)
		}
		if !known {
			faults = append(faults, fmt.Sprintf("%s has no file", k))
		}
	}
	if len(faults) > 0 {
		c.add(chkFiles, "", report.StatusWarn, "%s", strings.Join(faults, "; "))
	} else {
		c.add(chkFiles, "", report.StatusPass, "%s", plural(len(files), "file", "files"))
	}
}
