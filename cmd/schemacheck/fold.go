package main

import (
	"fmt"
	"maps"
	"slices"
)

// fold reduces the schema v to what it means for a value that the schema old accepts. It returns true
// when v accepts every such value, false when it accepts none of them, and otherwise a schema.
//
// What makes it smaller is a value that the enum of old refuses, and a property that old refuses
// because it is closed. A keyword that it does not know, and anything behind a $ref, stays as it is:
// the result then compares as different, and is reported.
func fold(old map[string]any, v any) any {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return v
	}
	if _, conditional := m["if"]; conditional {
		return foldCondition(old, m)
	}
	out := maps.Clone(m)
	oldProps, _ := old["properties"].(map[string]any)
	closed := old["type"] == "object" && old["additionalProperties"] == false && old["patternProperties"] == nil
	required := strSet(m["required"])
	for p := range required {
		if _, known := oldProps[p]; closed && !known {
			return false
		}
	}
	for p := range strSet(old["required"]) {
		required[p] = true
	}
	if props, ok := m["properties"].(map[string]any); ok {
		left := map[string]any{}
		for p, s := range props {
			op, known := oldProps[p].(map[string]any)
			if closed && !known {
				if _, there := oldProps[p]; !there {
					continue // No such value has the property.
				}
			}
			switch sub := fold(op, s); sub {
			case true:
			case false:
				if old["type"] == "object" && required[p] {
					return false
				}
				left[p] = s // It accepts a value without the property.
			default:
				left[p] = sub
			}
		}
		if out["properties"] = left; len(left) == 0 {
			delete(out, "properties")
		}
	}
	oldItems, _ := old["items"].(map[string]any)
	if s, ok := m["items"]; ok {
		switch sub := fold(oldItems, s); sub {
		case true:
			delete(out, "items")
		case false: // It accepts an empty list.
		default:
			out["items"] = sub
		}
	}
	if s, ok := m["contains"]; ok && m["minContains"] == nil && m["maxContains"] == nil {
		if sub := fold(oldItems, s); sub == false && old["type"] == "array" {
			return false
		}
	}
	if oldEnum, ok := old["enum"].([]any); ok {
		allowed := strSet(oldEnum)
		if c, ok := m["const"]; ok && !allowed[fmt.Sprint(c)] {
			return false
		}
		if vals, ok := m["enum"].([]any); ok {
			kept := slices.DeleteFunc(slices.Clone(vals), func(e any) bool { return !allowed[fmt.Sprint(e)] })
			if len(kept) == 0 {
				return false
			}
			out["enum"] = kept
		}
	}
	if s, ok := m["not"]; ok {
		switch sub := fold(old, s); sub {
		case true:
			return false
		case false:
			delete(out, "not")
		default:
			out["not"] = sub
		}
	}
	if alternatives, ok := m["anyOf"].([]any); ok {
		left := []any{}
		for _, s := range alternatives {
			switch sub := fold(old, s); sub {
			case true:
				delete(out, "anyOf")
			case false:
			default:
				left = append(left, sub)
			}
		}
		if _, open := out["anyOf"]; open {
			if len(left) == 0 {
				return false
			}
			out["anyOf"] = left
		}
	}
	if len(out) == 0 {
		return true
	}
	return out
}

// foldCondition is fold for {"if", "then", "else"} and nothing beside them.
func foldCondition(old, m map[string]any) any {
	for k := range m {
		if k != "if" && k != "then" && k != "else" {
			return m
		}
	}
	branch := func(k string) any {
		if s, ok := m[k]; ok {
			return fold(old, s)
		}
		return true
	}
	then, otherwise := branch("then"), branch("else")
	cond := fold(old, m["if"])
	switch {
	case cond == false:
		return otherwise
	case cond == true:
		return then
	case then == true && otherwise == true:
		return true
	}
	out := map[string]any{"if": cond}
	if then != true {
		out["then"] = then
	}
	if otherwise != true {
		out["else"] = otherwise
	}
	return out
}
