package main

import "testing"

func TestPatternWidens(t *testing.T) {
	cases := []struct {
		name, old, cur string
		want           bool
	}{
		{"an alternative added", `^[a-z/]+$`, `^([a-z/]+|x:.*)$`, true},
		{"added in front", `^[a-z]+$`, `^(?:x:.*|[a-z]+)$`, true},
		{"added to alternatives", `^(a|b)$`, `^(a|c|b)$`, true},
		{"a | in a class or group is no alternative", `^[a|b](c|d)$`, `^([a|b](c|d)|e)$`, true},
		{"an escaped bracket", `^\[a\)$`, `^(\[a\)|b)$`, true},
		{"the old one changed", `^[a-z]+$`, `^([a-z]{1,9}|x)$`, false},
		{"an alternative removed", `^(a|b)$`, `^(a|c)$`, false},
		{"something must follow", `^a$`, `^(a|b)c$`, false},
		{"two groups", `^a$`, `^(a|b)(c|d)$`, false},
		{"old has no end", `^a`, `^(a|b)$`, false},
		{"new has no start", `^a$`, `(a|b)$`, false},
		{"anchors on one alternative each", `^a|b$`, `^(a|b)$`, false},
		{"an escaped end", `^a\$`, `^(a\|b)$`, false},
		{"a group reference", `^(x)\1$`, `^((x)\1|b)$`, false},
		{"a look ahead", `^(?=a)b$`, `^((?=a)b|c)$`, false},
	}
	for _, c := range cases {
		if got := patternWidens(c.old, c.cur); got != c.want {
			t.Errorf("%s: %s -> %s: got %v", c.name, c.old, c.cur, got)
		}
	}
}
