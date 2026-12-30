// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package origin

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestAddresses(t *testing.T) {
	for in, want := range map[string]string{
		"Mail Jo.Doe@Acme.example.":                "jo.doe@acme.example",
		"<mailto:jo@acme.example?subject=x>":       "jo@acme.example",
		"?to=jo+x@acme.example&cc=":                "jo+x@acme.example",
		"jo@acme.example,kim@acme.example":         "jo@acme.example kim@acme.example",
		"müller@bücher.example":                    "müller@bücher.example",
		"app:canarypw9@db.acme.example":            "", // a password
		"with kim:canarypw9@mail.acme.example":     "",
		"postgres://app:x/canarypw9@db.example":    "",
		"To:jo@acme.example cc: kim@acme.example":  "jo@acme.example kim@acme.example",
		"https://shop.example/?to=jo@acme.example": "//shop.example jo@acme.example",
		"call +44 (0)20 7946 0000 now":             "+442079460000",
		"c++ 1+12345678901 a+b @me x@y @a.b":       "",
		"react@18.2.0 git@host.example:a/b":        "",
		"see http" + "s://u:p@Docs.example:8/x.":   "//docs.example",
	} {
		var got []string
		addresses(in, func(a string) { got = append(got, a) })
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%q: %q, want %q", in, g, want)
		}
	}
}

func TestAlone(t *testing.T) {
	for in, want := range map[string]bool{
		"jo@acme.example":                               true,
		" jo@acme.example ; kim@acme.example,":          true,
		`"Doe, Jo" <jo@acme.example>, kim@acme.example`: true,
		"Jo <jo@acme.example>":                          true,
		"+44 20 7946 0000":                              true,
		"mailto:jo@acme.example":                        true,
		"write to jo@acme.example":                      false,
		"Thanks, Jo. jo@acme.example wrote":             false,
		"jo":                                            false,
		"":                                              false,
	} {
		if aloneIn(in) != want {
			t.Errorf("%q", in)
		}
	}
}

func BenchmarkMet(b *testing.B) {
	t := strings.Repeat("Customer Marlow wrote from marlow@customer.example about 14 invoices on +44 20 7946 0000. ", 11000)
	b.SetBytes(int64(len(t)))
	for b.Loop() {
		New().Met("s", Place{Name: "a", MCP: true}, true, t)
	}
}

func BenchmarkPass(b *testing.B) {
	in, _ := json.Marshal(map[string]string{"to": "jo@acme.example", "body": strings.Repeat("Customer Marlow has fourteen open invoices. ", 100)})
	m := New()
	for b.Loop() {
		m.Pass("s", Place{Name: "b", MCP: true}, in)
	}
}

// What did not fit is said, whichever limit it met.
func TestTypedOverALimitIsUnsure(t *testing.T) {
	many := func(n int, f string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, f, i)
		}
		return b.String()
	}
	for name, c := range map[string]struct {
		prompts []string
		unsure  bool
	}{
		"little":              {[]string{"mail jo@acme.example", "and again jo@acme.example"}, false},
		"as many as fit":      {[]string{many(maxTyped, "a%d@acme.example ")}, false},
		"the same once more":  {[]string{many(maxTyped, "a%d@acme.example "), "a1@acme.example"}, false},
		"too many addresses":  {[]string{many(maxTyped+1, "a%d@acme.example ")}, true},
		"too many words":      {[]string{many(6000, "word%d ") + many(6000, "more%d ") + many(12000, "last%d ") + many(12000, "text%d ")}, true},
		"too many in a while": {[]string{many(16000, "word%d "), many(16000, "more%d "), many(16000, "last%d ")}, true},
		"a long prompt":       {[]string{strings.Repeat("a ", maxPrompt)}, true},
	} {
		m := New()
		for _, p := range c.prompts {
			m.Typed("s", p)
		}
		n := m.Pass("s", Place{Name: "mail", MCP: true}, json.RawMessage(`{"to":"kim@acme.example"}`))
		if n.Unsure != c.unsure {
			t.Errorf("%s: unsure %v", name, n.Unsure)
		}
	}
}
