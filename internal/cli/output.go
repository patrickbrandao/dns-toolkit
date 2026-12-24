package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"dnstoolkit/internal/report"
	"dnstoolkit/internal/ui"
)

// Formats of the standard output.
const (
	Text  = "text"
	JSON  = "json"  // one indented document
	JSONL = "jsonl" // JSON Lines: one object per line
)

// lineKey is the member that says what a line of JSON Lines is: the name of the
// list that the item comes from in the JSON document, or summary.
const (
	lineKey = "line"
	summary = "summary"
)

// Output writes the results of a program in the format that the user chose.
type Output struct {
	Out    io.Writer
	Format string

	color, noColor bool
	printer        *ui.Printer // of Out
}

// Flags adds -format, -color and -no-color.
func (o *Output) Flags(fs *flag.FlagSet) {
	o.Format = Text
	fs.Func("format", "what to write on stdout: text (default), json or jsonl (JSON Lines, one object per line)", func(s string) error {
		if s != Text && s != JSON && s != JSONL {
			return fmt.Errorf("it must be %s, %s or %s", Text, JSON, JSONL)
		}
		o.Format = s
		return nil
	})
	fs.BoolVar(&o.noColor, "no-color", false, "disable ANSI colours, in text and in JSON")
	fs.BoolVar(&o.color, "color", false, "force ANSI colours, in text and in JSON, even when stdout is not a TTY")
}

// Shortcut adds a flag without a value that means -format format.
func (o *Output) Shortcut(fs *flag.FlagSet, name, format, usage string) {
	fs.BoolFunc(name, usage, func(s string) error {
		on, err := strconv.ParseBool(s)
		switch {
		case err != nil:
			return err
		case on:
			o.Format = format
		case o.Format == format:
			o.Format = Text
		}
		return nil
	})
}

// OutputFlags adds the output flags that every program has.
func OutputFlags(fs *flag.FlagSet, stdout io.Writer) *Output {
	o := &Output{Out: stdout}
	o.addTo(fs)
	return o
}

func (o *Output) addTo(fs *flag.FlagSet) {
	o.Flags(fs)
	o.Shortcut(fs, "json", JSON, "write one JSON document; the same as -format json")
	o.Shortcut(fs, "jsonl", JSONL, "write JSON Lines, one object per line; the same as -format jsonl")
}

// JSON reports whether the output is for programs: JSON or JSON Lines.
func (o *Output) JSON() bool { return o.Format == JSON || o.Format == JSONL }

// Lines reports whether the output is JSON Lines.
func (o *Output) Lines() bool { return o.Format == JSONL }

// UI is the printer for the output. Its first call must not be concurrent.
func (o *Output) UI() *ui.Printer {
	if o.printer == nil || o.printer.Out != o.Out {
		o.printer = ui.New(o.Out, o.color, o.noColor)
	}
	return o.printer
}

// Buffer puts a buffer before Out, for long outputs. The program must call
// flush at the end.
func (o *Output) Buffer() (flush func() error) {
	color, w := o.UI().Color, bufio.NewWriter(o.Out)
	o.Out, o.printer = w, &ui.Printer{Out: w, Color: color}
	return w.Flush
}

// WriteJSON writes v, a JSON object. In JSON Lines each item of the lists named
// is a line, and the other members are the last one, the summary.
func (o *Output) WriteJSON(v any, lists ...string) error {
	data, err := encode(v)
	if err != nil {
		return err
	}
	if !o.Lines() {
		return o.write(data, true)
	}
	members, err := split(data)
	if err != nil {
		return err
	}
	rest := []member{}
	for _, m := range members {
		if !slices.Contains(lists, m.name) {
			rest = append(rest, m)
			continue
		}
		var items []json.RawMessage // none for null
		if err := json.Unmarshal(m.value, &items); err != nil {
			return err
		}
		for _, item := range items {
			if err := o.Line(m.name, item); err != nil {
				return err
			}
		}
	}
	return o.write(join(summary, rest), false)
}

// Report writes r, with more members in the JSON object. They are lists.
func (o *Output) Report(r *report.Report, extra map[string]any) error {
	if !o.JSON() {
		o.UI().PrintReport(r)
		return nil
	}
	data, err := r.JSON()
	if err != nil {
		return err
	}
	lists := []string{"results"}
	if len(extra) > 0 {
		more, err := encode(extra)
		if err != nil {
			return err
		}
		data = append(append(bytes.TrimSuffix(bytes.TrimSpace(data), []byte("}")), ','), more[1:]...)
		for name := range extra {
			lists = append(lists, name)
		}
	}
	return o.WriteJSON(json.RawMessage(data), lists...)
}

// Line writes one item of the list called name, for the programs that show the
// results as they come. A value that is not an object goes in "value".
func (o *Output) Line(name string, v any) error {
	data, err := encode(v)
	if err != nil {
		return err
	}
	members, err := split(data)
	if err != nil {
		members = []member{{"value", data}}
	}
	return o.write(join(name, members), false)
}

// Object writes v as it is: indented in JSON and in one line in JSON Lines. It
// is for streams of objects, which have no summary.
func (o *Output) Object(v any) error {
	data, err := encode(v)
	if err != nil {
		return err
	}
	return o.write(data, !o.Lines())
}

// write sends one object with a single call, because some programs write from
// several goroutines.
func (o *Output) write(data []byte, indent bool) error {
	var b bytes.Buffer
	if indent {
		if err := json.Indent(&b, data, "", "  "); err != nil {
			return err
		}
		data = b.Bytes()
	}
	_, err := o.Out.Write(append(o.UI().JSON(data), '\n'))
	return err
}

// encode is json.Marshal without the escapes for HTML.
func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return bytes.TrimSpace(b.Bytes()), err
}

type member struct {
	name  string
	value json.RawMessage
}

// split returns the members of an object in their order.
func split(data []byte) ([]member, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("not a JSON object: %.20s", data)
	}
	var out []member
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		m := member{name: t.(string)}
		if err := dec.Decode(&m.value); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

func join(line string, members []member) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "{%q:%q", lineKey, line)
	for _, m := range members {
		fmt.Fprintf(&b, ",%q:%s", m.name, m.value)
	}
	b.WriteByte('}')
	return []byte(b.String())
}
