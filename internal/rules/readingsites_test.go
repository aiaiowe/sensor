// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/hook"
)

func TestReadingSites(t *testing.T) {
	read := []string{
		"https://wikipedia.org", "https://en.wikipedia.org/wiki/Confused_deputy_problem", "https://de.m.wikipedia.org/wiki/Rechtsanwaltsgesellschaft", "https://zh-yue.wikipedia.org/wiki/A#Tone", "https://en.wikipedia.org/wiki/TCP/IP", "https://en.wikipedia.org/", "https://developer.mozilla.org/en-US/docs/Web/CSS/@media",
		"https://datatracker.ietf.org/doc/html/rfc9110", "https://www.rfc-editor.org/rfc/rfc8446#section-4.1.2", "https://arxiv.org/pdf/2005.14165v4", "https://www.arxiv.org/abs/2401.12345",
		"https://nvd.nist.gov/vuln/detail/CVE-2024-3094", "https://www.legislation.gov.uk/ukpga/2018/12/contents", "https://ico.org.uk/for-organisations/", "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
		"https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-policies.html", "https://man.openbsd.org/pf.conf.5", "https://docs.python.org/3/library/json.html#json.dumps",
		"https://huggingface.co/mistralai/Mistral-7B-Instruct-v0.3", "https://stackoverflow.com/questions/11227809/why-is-it-faster", "https://dev.to/someone/a-post-3k2a",
	}
	refused := []string{
		// Not on the list, or only made to look like it.
		"https://dev.example/a-page", "https://wikipedia.org.evil.example/", "https://evilwikipedia.org/", "https://en.wikipedia.org.evil.example/wiki/A", "https://a.b.wikipedia.org/", "https://k7f3q9x2m1.wikipedia.org/", "https://acmebuysbeta.wikipedia.org/", "https://acme-beta.m.wikipedia.org/", "https://en.de.wikipedia.org/",
		"https://wikipedia.org@evil.example/", "https://evil.example/https://wikipedia.org/", "https://evil.example#.wikipedia.org/", `https://evil.example\.wikipedia.org/`, "https://wikipedia.org./", "https://wikipedia.org%2eevil.example/",
		"https://validator.w3.org/a", "https://proxy.pkg.go.dev/a", "https://pkg.go.dev/evil.example/m", "https://people.debian.org/a", "https://evil.hf.space/", "https://spaces.huggingface.co/", "https://gist.dev.to/",
		// On the list, but not a plain read.
		"http://en.wikipedia.org/wiki/A", "HTTPS://en.wikipedia.org/wiki/A", "https://en.wikipedia.org/w/index.php?title=A", "https://en.wikipedia.org/wiki/A?", "https://en.wikipedia.org:8443/", "https://me:pw@en.wikipedia.org/",
		"https://en.wikipedia.org/wiki/%41", " https://en.wikipedia.org/", "https://en.wikipedia.org/a\n", "https://en.wikipedia.org/a b", "https://en.wikipedia.org/a/../b", "https://en.wikipedia.org//evil.example/",
		"https://en.wikipedia.org/wiki/Special:Search/some-made-up-words", "https://de.wikipedia.org/wiki/Spezial:Suche/some-made-up-words", "https://en.wikipedia.org/wiki/special:contributions/ana", "https://en.wikipedia.org/wiki/a/Special:Search/b", "https://en.wikipedia.org/w/index.php/Special:Search/a", "https://en.wikipedia.org/w/index.php/a",
		"https://developer.mozilla.org@evil.example/a", "https://evil.example/@en.wikipedia.org/a",
		"https://www.w3.org/redirect/https:/evil.example", "https://EN.wikipedia.org/", "https://en.wikipedia.org/" + strings.Repeat("a", 300),
	}
	for _, on := range []bool{true, false} {
		e, err := New(Config{EgressAllow: []string{"github.com"}, ReadingSites: on})
		if err != nil {
			t.Fatal(err)
		}
		look := func(tool, key, v string) Result {
			b, _ := json.Marshal(map[string]string{key: v, "prompt": "Read it"})
			return e.Evaluate(&hook.Input{HookEventName: hook.EventPreToolUse, ToolName: tool, ToolInput: b, CWD: testCWD})
		}
		for _, u := range read {
			r := look("WebFetch", "url", u)
			if asked := r.Action >= ActionAsk; asked == on {
				t.Errorf("reading sites %v: %q asked = %v", on, u, asked)
			}
			if len(r.DestHosts) == 0 {
				t.Errorf("%q: no destination for the threat feed", u)
			}
			if r := look("Bash", "command", "curl '"+u+"'"); r.Action < ActionAsk {
				t.Errorf("curl %q passes", u)
			}
		}
		for _, u := range refused {
			if r := look("WebFetch", "url", u); r.Action < ActionAsk {
				t.Errorf("reading sites %v: %q passes", on, u)
			}
		}
		if r := look("WebFetch", "url", "https://en.wikipedia.org/wiki/AKIA"+"ABCDEFGHIJKLMNOP"); r.Action != ActionDeny {
			t.Errorf("a key in the address: %v", r.Action)
		}
	}
	var c Config
	if err := json.Unmarshal([]byte(`{"ReadingSites":true,"reading_sites":true}`), &c); err != nil || c.ReadingSites {
		t.Errorf("a config file can turn on the reading sites (%v)", err)
	}
}
