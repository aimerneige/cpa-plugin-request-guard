package guard

import "strings"

// globMatch reports whether name matches pattern. A star matches any
// sequence of characters (including an empty one and "/"), a question mark
// matches exactly one byte, and a backslash escapes the next character
// (write \* or \? for a literal star or question mark). Unlike path.Match,
// a star crosses "/" so model names such as "models/gemini-2.5-pro" and tool
// names such as "mcp__server__tool" match predictably.
func globMatch(pattern, name string) bool {
	px, nx := 0, 0
	starPx, starNx := -1, -1
	for nx < len(name) {
		if px < len(pattern) {
			switch c := pattern[px]; c {
			case '*':
				starPx, starNx = px, nx
				px++
				continue
			case '?':
				px++
				nx++
				continue
			case '\\':
				if px+1 < len(pattern) && pattern[px+1] == name[nx] {
					px += 2
					nx++
					continue
				}
			default:
				if c == name[nx] {
					px++
					nx++
					continue
				}
			}
		}
		if starPx >= 0 {
			starNx++
			px, nx = starPx+1, starNx
			continue
		}
		return false
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}

// patternSet is a compiled list of glob patterns.
type patternSet struct {
	patterns []string
	fold     bool
}

func newPatternSet(patterns []string, fold bool) patternSet {
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if fold {
			p = strings.ToLower(p)
		}
		out = append(out, p)
	}
	return patternSet{patterns: out, fold: fold}
}

func (s patternSet) empty() bool { return len(s.patterns) == 0 }

// match returns the first pattern that matches name, or "" when none does.
func (s patternSet) match(name string) (string, bool) {
	if s.fold {
		name = strings.ToLower(name)
	}
	for _, p := range s.patterns {
		if globMatch(p, name) {
			return p, true
		}
	}
	return "", false
}
