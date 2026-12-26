package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Schema is the part of JSON Schema 2020-12 that describes the arguments of the
// tools. The server checks every call against it, so a tool only sees arguments
// that are valid.
type Schema struct {
	Type        string             `json:"type,omitempty"`
	Title       string             `json:"title,omitempty"`
	Description string             `json:"description,omitempty"`
	Properties  map[string]*Schema `json:"properties,omitempty"`
	Required    []string           `json:"required,omitempty"`
	Items       *Schema            `json:"items,omitempty"`
	Enum        []string           `json:"enum,omitempty"`
	Default     any                `json:"default,omitempty"`
	Examples    []any              `json:"examples,omitempty"`
	Pattern     string             `json:"pattern,omitempty"`
	Minimum     *float64           `json:"minimum,omitempty"`
	Maximum     *float64           `json:"maximum,omitempty"`
	MinLength   int                `json:"minLength,omitempty"`
	MaxLength   int                `json:"maxLength,omitempty"`
	MinItems    int                `json:"minItems,omitempty"`
	MaxItems    int                `json:"maxItems,omitempty"`
	// Additional is only written when it is false.
	Additional *bool `json:"additionalProperties,omitempty"`

	re *regexp.Regexp
}

// maxDepth bounds the nesting of the arguments of a call.
const maxDepth = 8

// Object describes the arguments of a tool. Other names are refused, because an
// argument that is silently ignored misleads who sent it.
func Object(props map[string]*Schema, required ...string) *Schema {
	no := false
	return &Schema{Type: "object", Properties: props, Required: required, Additional: &no}
}

// Str is a text.
func Str(desc string) *Schema { return &Schema{Type: "string", Description: desc} }

// Bool is a true or false value.
func Bool(desc string) *Schema { return &Schema{Type: "boolean", Description: desc} }

// Int is a whole number from min to max.
func Int(desc string, min, max float64) *Schema {
	return &Schema{Type: "integer", Description: desc, Minimum: &min, Maximum: &max}
}

// Num is a number from min to max.
func Num(desc string, min, max float64) *Schema {
	return &Schema{Type: "number", Description: desc, Minimum: &min, Maximum: &max}
}

// Enum is one of some texts.
func Enum(desc string, values ...string) *Schema {
	return &Schema{Type: "string", Description: desc, Enum: values}
}

// Strs is a list with up to max texts.
func Strs(desc string, max int) *Schema {
	return &Schema{Type: "array", Description: desc, Items: &Schema{Type: "string"}, MaxItems: max}
}

// Def sets the default and returns s. Numbers become float64, as those of a call.
func (s *Schema) Def(v any) *Schema {
	if n, ok := v.(int); ok {
		v = float64(n)
	}
	s.Default = v
	return s
}

// Eg adds examples and returns s.
func (s *Schema) Eg(v ...any) *Schema { s.Examples = append(s.Examples, v...); return s }

// Max sets the longest text and returns s.
func (s *Schema) Max(n int) *Schema { s.MaxLength = n; return s }

// Match sets the pattern of a text and returns s.
func (s *Schema) Match(re string) *Schema {
	s.Pattern, s.re = re, regexp.MustCompile(re)
	return s
}

// Check validates args and returns them with the defaults filled in. Models often
// write a single text where a list goes, or a number between quotes; what has only
// one reading is accepted. The error says how to correct the call.
func (s *Schema) Check(args json.RawMessage) (map[string]any, error) {
	if len(bytes.TrimSpace(args)) == 0 || string(bytes.TrimSpace(args)) == "null" {
		args = json.RawMessage("{}")
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("the arguments are not valid JSON: %v", err)
	}
	out, err := s.check("arguments", v, 0)
	if err != nil {
		return nil, err
	}
	return out.(map[string]any), nil
}

func (s *Schema) check(path string, v any, depth int) (any, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("%s: nested too deep", path)
	}
	switch s.Type {
	case "object":
		return s.object(path, v, depth)
	case "array":
		list, ok := v.([]any)
		if !ok {
			switch v := v.(type) {
			case string:
				// One text, or several separated by commas.
				for _, p := range strings.Split(v, ",") {
					if p = strings.TrimSpace(p); p != "" {
						list = append(list, p)
					}
				}
			case json.Number:
				list = []any{v}
			default:
				return nil, fmt.Errorf("%s must be a list", path)
			}
		}
		if s.MaxItems > 0 && len(list) > s.MaxItems {
			return nil, fmt.Errorf("%s has %d items; the most is %d", path, len(list), s.MaxItems)
		}
		if len(list) < s.MinItems {
			return nil, fmt.Errorf("%s needs at least %d item(s)", path, s.MinItems)
		}
		out := make([]any, len(list))
		for i, item := range list {
			var err error
			if out[i], err = s.Items.check(fmt.Sprintf("%s[%d]", path, i), item, depth+1); err != nil {
				return nil, err
			}
		}
		return out, nil
	case "string":
		return s.text(path, v)
	case "boolean":
		switch v := v.(type) {
		case bool:
			return v, nil
		case string:
			if v == "true" || v == "false" {
				return v == "true", nil
			}
		}
		return nil, fmt.Errorf("%s must be true or false", path)
	case "integer", "number":
		return s.number(path, v)
	}
	return v, nil
}

func (s *Schema) object(path string, v any, depth int) (any, error) {
	in, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s must be an object", path)
	}
	out := map[string]any{}
	for name, value := range in {
		p := s.Properties[name]
		if p == nil {
			if s.Additional != nil && !*s.Additional {
				return nil, fmt.Errorf("there is no argument %q; the arguments are: %s", clip(name), strings.Join(s.names(), ", "))
			}
			out[name] = value
			continue
		}
		if value == nil {
			continue // null is the same as absent
		}
		checked, err := p.check(name, value, depth+1)
		if err != nil {
			return nil, err
		}
		out[name] = checked
	}
	for _, name := range s.Required {
		if _, ok := out[name]; !ok {
			return nil, fmt.Errorf("the argument %q is required: %s", name, s.Properties[name].Description)
		}
	}
	for name, p := range s.Properties {
		if _, ok := out[name]; !ok && p.Default != nil {
			out[name] = p.Default
		}
	}
	return out, nil
}

func (s *Schema) names() []string {
	names := make([]string, 0, len(s.Properties))
	for name := range s.Properties {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (s *Schema) text(path string, v any) (any, error) {
	var t string
	switch v := v.(type) {
	case string:
		t = v
	case json.Number:
		t = v.String()
	default:
		return nil, fmt.Errorf("%s must be a text", path)
	}
	if !utf8.ValidString(t) || strings.ContainsRune(t, 0) {
		return nil, fmt.Errorf("%s has characters that are not valid", path)
	}
	if len(s.Enum) > 0 {
		for _, e := range s.Enum {
			if strings.EqualFold(e, t) {
				return e, nil
			}
		}
		return nil, fmt.Errorf("%s is %q; it must be one of: %s", path, clip(t), strings.Join(s.Enum, ", "))
	}
	if s.MaxLength > 0 && utf8.RuneCountInString(t) > s.MaxLength {
		return nil, fmt.Errorf("%s has more than %d characters", path, s.MaxLength)
	}
	if utf8.RuneCountInString(t) < s.MinLength {
		return nil, fmt.Errorf("%s must not be empty", path)
	}
	if s.re != nil && !s.re.MatchString(t) {
		return nil, fmt.Errorf("%s is %q, which does not have the expected form: %s", path, clip(t), s.Description)
	}
	return t, nil
}

func (s *Schema) number(path string, v any) (any, error) {
	var text string
	switch v := v.(type) {
	case json.Number:
		text = v.String()
	case string:
		text = strings.TrimSpace(v)
	default:
		return nil, fmt.Errorf("%s must be a number", path)
	}
	n, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
		return nil, fmt.Errorf("%s must be a number", path)
	}
	if s.Type == "integer" && n != math.Trunc(n) {
		return nil, fmt.Errorf("%s must be a whole number", path)
	}
	if s.Minimum != nil && n < *s.Minimum || s.Maximum != nil && n > *s.Maximum {
		return nil, fmt.Errorf("%s is %s; it must be from %s to %s", path, text, limit(s.Minimum), limit(s.Maximum))
	}
	return n, nil
}

func limit(n *float64) string {
	if n == nil {
		return "any"
	}
	return strconv.FormatFloat(*n, 'f', -1, 64)
}

// clip shortens a text that goes back in an error.
func clip(s string) string {
	if utf8.RuneCountInString(s) <= 80 {
		return s
	}
	return string([]rune(s)[:80]) + "…"
}
