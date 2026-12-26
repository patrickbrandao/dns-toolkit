// Package compare finds the differences between what servers answer to the
// same questions, or between a server and a saved snapshot.
package compare

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/pool"
)

// Options selects what counts as a difference besides the RCODE and records.
type Options struct {
	TTL   bool // TTLs must be equal
	Flags bool // AA, RA and AD must be equal

	// SkipCachedTTL leaves out the TTLs of answers without AA: in a cache they go
	// down with time, so different values say nothing about the data.
	SkipCachedTTL bool
	// TTLSlack is how far apart, in seconds, TTLs may be.
	TTLSlack uint32
}

// Diff lists how got differs from want, one item per difference. Two failures
// to answer are a difference too: nothing was compared.
func Diff(want, got answer.Answer, opt Options) []string {
	switch {
	case got.Error != "":
		return []string{"no answer: " + got.Error}
	case want.Error != "":
		return []string{"the reference gave no answer: " + want.Error}
	}
	var out []string
	if want.Rcode != got.Rcode {
		out = append(out, fmt.Sprintf("rcode %s, expected %s", got.Rcode, want.Rcode))
	}
	if w, g := strings.Join(want.Flags, " "), strings.Join(got.Flags, " "); opt.Flags && w != g {
		out = append(out, fmt.Sprintf("flags [%s], expected [%s]", g, w))
	}
	ttl := opt.TTL && !(opt.SkipCachedTTL && !(slices.Contains(want.Flags, "AA") && slices.Contains(got.Flags, "AA")))
	w, g := index(want), index(got)
	for _, key := range sortedKeys(w) {
		other, ok := g[key]
		switch {
		case !ok:
			out = append(out, "missing "+key)
		case ttl && max(other, w[key])-min(other, w[key]) > opt.TTLSlack:
			out = append(out, fmt.Sprintf("ttl %d, expected %d: %s", other, w[key], key))
		}
	}
	for _, key := range sortedKeys(g) {
		if _, ok := w[key]; !ok {
			out = append(out, "extra   "+key)
		}
	}
	return out
}

// index maps each distinct record to its TTL.
func index(a answer.Answer) map[string]uint32 {
	out := map[string]uint32{}
	for _, r := range a.Records {
		out[r.Name+" "+r.Type+" "+r.Data] = r.TTL
	}
	return out
}

func sortedKeys(m map[string]uint32) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Collect asks every server every question, with at most parallel queries at
// the same time. The result is indexed by server, then by question. With referrals,
// the answer about a delegated name has the NS of the delegation.
func Collect(servers []answer.Server, questions []answer.Question, parallel int, referrals bool) [][]answer.Answer {
	ask := answer.Server.Ask
	if referrals {
		ask = answer.Server.AskReferral
	}
	out := make([][]answer.Answer, len(servers))
	for s := range servers {
		out[s] = make([]answer.Answer, len(questions))
	}
	pool.Run(len(servers)*len(questions), parallel, func(i int) {
		s, q := i%len(servers), i/len(servers)
		out[s][q] = ask(servers[s], questions[q])
	})
	return out
}

// Snapshot is a saved set of answers, to compare with after a change.
type Snapshot struct {
	Version int       `json:"version"`
	Time    time.Time `json:"time"`
	Server  string    `json:"server"`
	Entries []Entry   `json:"entries"`
}

// Entry is one question of a snapshot.
type Entry struct {
	answer.Question
	Answer answer.Answer `json:"answer"`
}

// Since version 2, the answer about a delegated name has the NS of the delegation.
const snapshotVersion = 2

// Referrals reports whether the snapshot has the NS of delegations. Compared with
// one that does not, all of them would seem to be new.
func (s *Snapshot) Referrals() bool { return s.Version >= 2 }

// NewSnapshot builds a snapshot of one server's answers.
func NewSnapshot(server string, questions []answer.Question, answers []answer.Answer) *Snapshot {
	s := &Snapshot{Version: snapshotVersion, Time: time.Now().UTC().Truncate(time.Second), Server: server}
	for i, q := range questions {
		s.Entries = append(s.Entries, Entry{q, answers[i]})
	}
	return s
}

// Save writes the snapshot without ever leaving a partial file at path.
func (s *Snapshot) Save(path string) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".snapshot-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(data, '\n'))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), 0o644)
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	return err
}

// LoadSnapshot reads a file written by Save, also by that of older versions.
func LoadSnapshot(path string) (*Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if s.Version < 1 || s.Version > snapshotVersion || len(s.Entries) == 0 {
		return nil, fmt.Errorf("%s is not a snapshot with entries, of version %d or older", path, snapshotVersion)
	}
	return &s, nil
}
