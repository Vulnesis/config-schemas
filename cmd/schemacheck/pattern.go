package main

import (
	"regexp"
	"strings"
)

// outsideSimple finds what makes two patterns impossible to compare by their
// alternatives: a reference to a numbered or named group, which means another
// group once alternatives are added, and every (? form except (?:.
var outsideSimple = regexp.MustCompile(`\\[1-9k]|\(\?[^:]`)

// patternWidens reports whether cur provably accepts every value old accepts:
// both are anchored at both ends, and every alternative of old is still, letter
// for letter, an alternative of cur. Anything it cannot prove is false, also
// when the new pattern does accept more.
func patternWidens(old, cur string) bool {
	oa, ok1 := patternAlternatives(old)
	na, ok2 := patternAlternatives(cur)
	if !ok1 || !ok2 {
		return false
	}
	have := map[string]bool{}
	for _, a := range na {
		have[a] = true
	}
	for _, a := range oa {
		if !have[a] {
			return false
		}
	}
	return true
}

// patternAlternatives splits ^(a|b)$ or ^a$ into its alternatives. It is false
// for a pattern of any other form, such as ^a|b$, where each anchor belongs to
// one alternative only.
func patternAlternatives(p string) ([]string, bool) {
	if outsideSimple.MatchString(p) {
		return nil, false
	}
	body, ok := strings.CutPrefix(p, "^")
	if !ok {
		return nil, false
	}
	if body, ok = strings.CutSuffix(body, "$"); !ok {
		return nil, false
	}
	parts, ok := splitAlternatives(body)
	if !ok {
		return nil, false
	}
	if len(parts) > 1 {
		return nil, false
	}
	for _, open := range []string{"(?:", "("} {
		in, ok := strings.CutPrefix(body, open)
		if !ok {
			continue
		}
		// The last parenthesis must close the first one: (a)(b) is not one
		// group, and splitAlternatives refuses its inside, a)(b.
		if in, ok = strings.CutSuffix(in, ")"); !ok {
			break
		}
		if inner, ok := splitAlternatives(in); ok {
			return inner, true
		}
		break
	}
	return parts, true
}

// splitAlternatives splits s at each | that is in no group and no character
// class. It is false when the groups or classes of s are not closed in s.
func splitAlternatives(s string) ([]string, bool) {
	var out []string
	depth, start, class := 0, 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
			if i == len(s) {
				return nil, false
			}
		case class:
			class = c != ']'
		case c == '[':
			class = true
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth < 0 {
				return nil, false
			}
		case c == '|' && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if depth != 0 || class {
		return nil, false
	}
	return append(out, s[start:]), true
}
