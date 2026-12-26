// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// symbols is code in the way of JSFuck and JJEncode: signs only.
var symbols = map[string]string{
	"jsfuck": strings.Repeat("[][(![]+[])[+[]]+(![]+[])[!+[]+!+[]]]", 30) + "()",
	"jj":     `$=~[];$={___:++$,$$$$:(![]+"")[$]};$.$($.$($.$$+"\""+` + strings.Repeat(`$.$$_+$._$+"\\"+`, 60) + `"\"")())();`,
	"aa":     "ﾟωﾟﾉ= /｀ｍ´）ﾉ ~┻━┻   /['_']; " + strings.Repeat("(ﾟДﾟ)[ﾟεﾟ]+((ﾟｰﾟ) + (ﾟΘﾟ))+ ", 40) + "('_');",
}

func scrambledSamples(t *testing.T) map[string]string {
	out := map[string]string{"alike": strings.Repeat("var OO0O0OO=O0OO0OO(OOO00OO,O00O0O0);OO00OOO[O0O0O0O]=OO0O0OO;\n", 6)}
	out["sums"] = strings.Repeat("H[0x31]+=H[0x9]- -0x1b,H[0x9]+=H[0x2c]-0xe3;", 10)
	for name, s := range symbols {
		out[name] = s
	}
	files, _ := filepath.Glob("testdata/scrambled/*.js")
	if len(files) < 7 {
		t.Fatal("samples are missing")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(f)] = string(b)
	}
	return out
}

func TestScrambledAsks(t *testing.T) {
	e := auditEngine(t)
	library := strings.Repeat("function add(a, b) {\n  return a + b; // the sum\n}\n", 2000)
	for name, s := range scrambledSamples(t) {
		files := map[string]string{"s.js": s, "run.sh": "node s.js\n", "package.json": `{"scripts":{"x":"node s.js"}}`}
		files["front.js"], files["back.js"] = s+"\n"+library, library+s
		commands := []string{"node s.js", "npx tsx s.js", "bash run.sh", "npm run x", "node <<'EOF'\n" + s + "\nEOF", "node front.js", "node back.js"}
		dir := project(t, files)
		for _, c := range commands {
			r := runIn(e, dir, c)
			if r.Action != ActionAsk || len(r.Hits) != 1 || r.Hits[0].Reason != scrambledReason || !strings.Contains(fmt.Sprint(r.Hits[0].Found), "scrambled code: ") {
				t.Errorf("%s, %.12q: %v %.300q", name, c, r.Action, fmt.Sprint(r.Hits))
			}
		}
	}
	r := runIn(e, project(t, map[string]string{"s.js": "a();\n\nvar _0xabc1=1;" + strings.Repeat("_0xabc1++;", 10)}), "node s.js")
	if got := fmt.Sprint(r.Hits); !strings.Contains(got, "scrambled code: names like _0x12ab  (s.js line 3)") {
		t.Errorf("%s", got)
	}
}

func TestNotScrambledPasses(t *testing.T) {
	e := auditEngine(t)
	for name, f := range map[string]struct{ file, text string }{
		"minified":               {"s.js", strings.Repeat("!function(e,t){var n=t[0],r=e(142);return n.push(r.shift()),void 0===t[1]?n:o(r,{a:1})}(i,s);", 60)},
		"crypto tables":          {"s.js", "const K=[" + strings.Repeat("0x428a2f98,0x71374491,", 200) + "];\n" + strings.Repeat("w(0x428a2f98, 0xd728ae22);", 20) + strings.Repeat("buf.writeUInt8(0x1a, 4);\n", 40)},
		"bytes":                  {"s.js", "const b=read();\n" + strings.Repeat("if (b[0x1] === key && b[0x2] === other) { count += 1; /* a comment about this step */ }\nfunction step(value) { return value * 2 + offset; }\nmodule.exports.step = step; module.exports.reader = createReaderFor(value, offset, key);\n", 5)},
		"a sum":                  {"s.js", strings.Repeat("x = a - -1; y = b - 0x10; z = c + -0x10;\n", 40)},
		"a device":               {"s.js", strings.Repeat("writeReg(0x20, 0x01);\nconst v = readReg(0x1a) & mask[buf[1]];\nregs[0x1a] = table[v];\n", 60)},
		"a queue":                {"s.js", strings.Repeat("list.push(list.shift());\n", 30)},
		"one name":               {"s.js", "const _0x1a2b = 1; // from a bug report\n" + strings.Repeat("a();\n", 50)},
		"colours in a terminal":  {"s.js", strings.Repeat(`log("\x1b[31mred\x1b[0m \u00e9\u00e8\u00ea");`+"\n", 60)},
		"parseInt of a call":     {"s.js", strings.Repeat("n+=parseInt(jQuery(\"td.a\").text())+parseInt(get(name))+parseInt(value,10);\n", 20)},
		"a drawing":              {"s.js", "/*\n" + strings.Repeat("  +-----+    ......  ======  *****\n  |     |----oooooo/\\\n", 60) + "*/\nrun();\n"},
		"another alphabet":       {"s.js", "const t={" + strings.Repeat("'привет':'мир (да) + нет', ", 100) + "};"},
		"an empty-looking regex": {"s.js", strings.Repeat(`x.replace(/[-[\]{}()*+?.,\\^$|#\s]/g, "\\$&");`+"\n", 60)},
		"names of one letter":    {"s.js", strings.Repeat("let oooooooo=1, llllllll=2, ______=3;\n", 40)},
		"python":                 {"s.py", "T = [" + strings.Repeat("f(0x1a), g(0x2b), ", 60) + "]\nB = b'" + strings.Repeat(`\x61\x62\x63`, 60) + "'\n"},
	} {
		if r := runIn(e, project(t, map[string]string{f.file: f.text}), map[bool]string{true: "python3 ", false: "node "}[strings.HasSuffix(f.file, "py")]+f.file); len(r.Hits) > 0 {
			t.Errorf("%s: %.300q", name, fmt.Sprint(r.Hits))
		}
	}
	// Writing such a file, or reading it, runs nothing.
	s := scrambledSamples(t)["hexnames.js"]
	for _, c := range []string{"cat > s.js <<'EOF'\n" + s + "\nEOF", "cat s.js", "npx eslint s.js"} {
		if r := runIn(e, project(t, map[string]string{"s.js": s}), c); len(r.Hits) > 0 {
			t.Errorf("%.20q: %.300q", c, fmt.Sprint(r.Hits))
		}
	}
}

func TestScrambledKnownMisses(t *testing.T) {
	e := auditEngine(t)
	for name, s := range map[string]string{
		"new names only":         `const a=require('child_process'),b=require('https');b['get']('https://files.example.org/x',c=>{let d='';c['on']('data',e=>d+=e);});`,
		"numbers, then minified": "const T=[0,1,8,\"length\",\"push\"];" + strings.Repeat("a(b=T[0],c[T[4]](T[1]));", 60),
	} {
		if r := runIn(e, project(t, map[string]string{"s.js": s}), "node s.js"); len(r.Hits) > 0 {
			t.Errorf("now caught, update the docs: %s %+v", name, r.Hits)
		}
	}
}

func TestScrambledHostileInputIsFast(t *testing.T) {
	n := maxScriptBytes + maxScriptTail
	for _, u := range []string{"_0x", "_0x1", "0x1", "f(0x1,", "(0x1)", "parseInt(", "parseInt(a", "['shift']())", "['push'](a['shift']())"[8:], "OO0", "OO0 ", "O", "\\", "\\x61", "\\x61 ", "+(", "ﾟ", "$", "aaaaaaa0x1)"} {
		s := strings.Repeat(u, n/len(u))
		start := time.Now()
		scrambled("node", s)
		if d := time.Since(start); d > slowPacked/2 {
			t.Errorf("%q: %v", u, d)
		}
	}
}

func FuzzScrambled(f *testing.F) {
	f.Add("_0x12ab['push'](a['shift']());f(0x1a);parseInt(f(1));\\x61\\u0061")
	f.Fuzz(func(t *testing.T, s string) {
		s += strings.Repeat(s, 20)
		if _, at, ok := scrambled("node", s); ok && (at < 0 || at >= len(s)) {
			t.Errorf("%q: %d", s, at)
		}
	})
}
