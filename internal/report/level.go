package report

// Level is how strongly the RFC cited by a result states what was checked, in
// the words of RFC 2119. It is read in the text of the section, and does not come
// from the status nor from Required.
type Level string

const (
	LevelMust   Level = "MUST"   // MUST, MUST NOT, SHALL, REQUIRED
	LevelShould Level = "SHOULD" // SHOULD, SHOULD NOT, RECOMMENDED
	LevelMay    Level = "MAY"    // MAY, OPTIONAL
	// LevelNone is for sections that do not use those words for what was checked,
	// as in every RFC from before RFC 2119, and for results that only inform.
	LevelNone Level = "NONE"
)

// Ref is a citation with the level of what it says. Build it with Must, Should,
// May or None, so that no check can cite an RFC without declaring the level.
type Ref struct {
	RFC   string
	Level Level
}

// Must cites a section that uses MUST, MUST NOT or SHALL.
func Must(rfc string) Ref { return Ref{rfc, LevelMust} }

// Should cites a section that uses SHOULD, SHOULD NOT or RECOMMENDED.
func Should(rfc string) Ref { return Ref{rfc, LevelShould} }

// May cites a section that uses MAY or OPTIONAL.
func May(rfc string) Ref { return Ref{rfc, LevelMay} }

// None cites a section without those words about what was checked.
func None(rfc string) Ref { return Ref{rfc, LevelNone} }

// Valid reports whether the level was declared.
func (l Level) Valid() bool {
	return l == LevelMust || l == LevelShould || l == LevelMay || l == LevelNone
}
