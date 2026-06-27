// Package license evaluates SPDX license expressions against a banned list.
//
// The grammar is the subset of SPDX 2.3 Annex D that shows up in SBOMs:
// license ids, LicenseRef-*, AND, OR, WITH and parentheses. AND binds tighter
// than OR. A "+" suffix is kept as part of the id.
package license

import (
	"fmt"
	"sort"
	"strings"
)

type node struct {
	op    string // "AND", "OR" or "" for a leaf
	id    string
	left  *node
	right *node
}

type parser struct {
	toks []string
	pos  int
}

func tokenize(s string) []string {
	s = strings.ReplaceAll(s, "(", " ( ")
	s = strings.ReplaceAll(s, ")", " ) ")
	return strings.Fields(s)
}

// Parse parses an expression. A bare name with spaces (a CycloneDX
// license.name such as "Apache License 2.0") is not an expression; callers
// should treat it as a single opaque id, which Banned does.
func parse(s string) (*node, error) {
	p := &parser{toks: tokenize(s)}
	if len(p.toks) == 0 {
		return nil, fmt.Errorf("empty license expression")
	}
	n, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected %q in %q", p.toks[p.pos], s)
	}
	return n, nil
}

func (p *parser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *parser) or() (*node, error) {
	l, err := p.and()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "OR") {
		p.pos++
		r, err := p.and()
		if err != nil {
			return nil, err
		}
		l = &node{op: "OR", left: l, right: r}
	}
	return l, nil
}

func (p *parser) and() (*node, error) {
	l, err := p.atom()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "AND") {
		p.pos++
		r, err := p.atom()
		if err != nil {
			return nil, err
		}
		l = &node{op: "AND", left: l, right: r}
	}
	return l, nil
}

func (p *parser) atom() (*node, error) {
	t := p.peek()
	switch {
	case t == "":
		return nil, fmt.Errorf("expression ends early")
	case t == "(":
		p.pos++
		n, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("missing )")
		}
		p.pos++
		return n, nil
	case t == ")" || strings.EqualFold(t, "AND") || strings.EqualFold(t, "OR") || strings.EqualFold(t, "WITH"):
		return nil, fmt.Errorf("unexpected %q", t)
	}
	p.pos++
	// "GPL-2.0-only WITH Classpath-exception-2.0": the exception only adds
	// permissions, so the base license decides.
	if strings.EqualFold(p.peek(), "WITH") {
		p.pos++
		if p.peek() == "" || p.peek() == "(" || p.peek() == ")" {
			return nil, fmt.Errorf("WITH needs an exception id")
		}
		p.pos++
	}
	return &node{id: t}, nil
}

// banned returns the banned ids that cannot be avoided under this
// expression. Under OR the component is acceptable if any branch is clean.
func (n *node) banned(set map[string]bool) []string {
	switch n.op {
	case "AND":
		return append(n.left.banned(set), n.right.banned(set)...)
	case "OR":
		l := n.left.banned(set)
		if len(l) == 0 {
			return nil
		}
		r := n.right.banned(set)
		if len(r) == 0 {
			return nil
		}
		return append(l, r...)
	default:
		if set[strings.ToLower(n.id)] {
			return []string{n.id}
		}
		return nil
	}
}

// Set is a case-insensitive banned list.
type Set map[string]bool

func NewSet(ids []string) Set {
	s := Set{}
	for _, id := range ids {
		s[strings.ToLower(id)] = true
	}
	return s
}

// Banned evaluates every expression of a component (all of them apply) and
// returns the banned license ids that the component cannot avoid, sorted and
// deduplicated. An expression that does not parse is compared as a whole
// string, which catches free-text names listed in the banned set.
func (s Set) Banned(exprs []string) []string {
	seen := map[string]bool{}
	for _, e := range exprs {
		n, err := parse(e)
		if err != nil {
			if s[strings.ToLower(strings.TrimSpace(e))] {
				seen[strings.TrimSpace(e)] = true
			}
			continue
		}
		for _, id := range n.banned(s) {
			seen[id] = true
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Valid reports whether s parses as an SPDX expression.
func Valid(s string) bool {
	_, err := parse(s)
	return err == nil
}
