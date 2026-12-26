package dnspropagation

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/atlas"
	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/propagation"
)

// atlasBase is another address for the tests, which use a local server.
var atlasBase string

// atlasPoll is shorter in the tests.
var atlasPoll time.Duration

// atlasRun asks the probes of RIPE Atlas instead of the resolvers.
type atlasRun struct {
	q      answer.Question
	id     int // read this one instead of creating it
	from   []atlas.Source
	public bool
	yes    bool
	wait   time.Duration
	key    atlas.Key
	base   string
}

// atlasInfo is what the JSON output says about the measurement.
type atlasInfo struct {
	ID      int    `json:"measurement"`
	URL     string `json:"url"`
	Time    string `json:"started,omitempty"` // of a measurement that already existed
	Created bool   `json:"created"`
	Public  bool   `json:"public"`
	Probes  int    `json:"probes_requested,omitempty"`
	Chosen  int    `json:"probes_scheduled,omitempty"`
	Replied int    `json:"probes_replied"`
	Ended   bool   `json:"ended"` // no more results are to be expected
	Credits int    `json:"estimated_credits,omitempty"`
}

func (a atlasRun) run(ctx context.Context, o *cli.Output, expected func() (propagation.Expected, error), stderr io.Writer) int {
	total := 0
	var places []string
	for _, s := range a.from {
		total += s.Requested
		places = append(places, fmt.Sprintf("%d in %s", s.Requested, s.Value))
	}
	if a.id == 0 {
		visible := "The measurement and its results will be public."
		if !a.public {
			visible = "The measurement will not be public, but RIPE NCC and the probes see it."
		}
		fmt.Fprintf(stderr, "RIPE Atlas: one measurement of %s with %d probes (%s), about %d credits of your account.\n"+
			"The name is sent to third parties: RIPE NCC, the probes and their resolvers. %s\n"+
			"The probes ask over UDP: an answer over %d bytes comes truncated and cannot be judged, but costs the same.\n",
			a.q, total, strings.Join(places, ", "), atlas.Cost(total), visible, atlas.Payload)
		if !a.yes {
			fmt.Fprintln(stderr, "error: nothing was sent; repeat with -yes to accept this")
			return 2
		}
		if a.key.Empty() {
			fmt.Fprintf(stderr, "error: creating a measurement needs an API key of RIPE Atlas, in the variable %s or in -atlas-key-file\n", atlas.KeyVariable)
			return 2
		}
	}
	// Before spending credits: without this, the answers could not be judged.
	exp, err := expected()
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	c := atlas.Client{Key: a.key, Base: a.base, Poll: atlasPoll}
	info := &atlasInfo{ID: a.id, Public: a.public}
	if a.id == 0 {
		if info.ID, err = c.Create(ctx, a.q, a.from, a.public); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		info.Created, info.Probes, info.Credits = true, total, atlas.Cost(total)
	} else {
		m, err := c.Get(ctx, a.id)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		if err := m.Matches(a.q); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		info.Public = m.Public
		if m.Start > 0 {
			info.Time = time.Unix(m.Start, 0).UTC().Format(time.RFC3339)
		}
	}
	info.URL = fmt.Sprintf("https://atlas.ripe.net/measurements/%d/", info.ID)
	fmt.Fprintf(stderr, "Measurement %d: %s\n", info.ID, info.URL)
	again := fmt.Sprintf("read it later with -atlas-id %d, at no cost", info.ID)
	got, waitErr := c.Wait(ctx, info.ID, a.q, a.wait, func(got, of int) {
		fmt.Fprintf(stderr, "%d of %d probes sent results\n", got, of)
	})
	if waitErr != nil {
		fmt.Fprintf(stderr, "error: %v; %s\n", waitErr, again)
		if len(got.Replies) == 0 {
			return 1
		}
	}
	info.Chosen, info.Replied, info.Ended = got.Scheduled, got.Probes, got.Ended
	c.Places(ctx, got.Replies)
	var answers []propagation.Reply
	for _, r := range got.Replies {
		name := fmt.Sprintf("probe %d", r.Probe)
		if r.Country != "" {
			name += " " + r.Country
		}
		if r.ASN > 0 {
			name += fmt.Sprintf(" AS%d", r.ASN)
		}
		answers = append(answers, propagation.Reply{Resolver: r.Resolver, Name: name, Answer: r.Answer})
	}
	round := propagation.Judge(a.q, exp, answers)
	if o.JSON() {
		if err := printJSON(o, a.q, round, info); err != nil {
			fmt.Fprintln(stderr, "error: writing JSON:", err)
			return 1
		}
	} else {
		printText(o.UI(), o.Out, a.q, round)
		text := fmt.Sprintf("RIPE Atlas measurement %d, %d probe(s): %s", info.ID, info.Replied, info.URL)
		if info.Time != "" {
			text += ", started at " + info.Time
		}
		if asked := max(info.Probes, info.Chosen); asked > info.Replied {
			text += fmt.Sprintf("\nOnly %d of %d probes sent results", info.Replied, asked)
			if !info.Ended {
				text += " so far; " + again
			}
		}
		fmt.Fprintln(o.Out, o.UI().Dim(text))
	}
	if !round.Complete || waitErr != nil {
		return 1
	}
	return 0
}
