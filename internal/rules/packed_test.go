// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// payload is n bytes that stand in for hidden code. Nothing here is ever run.
func payload(n int) []byte {
	r := rand.New(rand.NewPCG(1, 2))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.IntN(256))
	}
	return b
}

// sourceMap is the line that a build tool leaves at the end of a file.
func sourceMap(json string) string {
	return "//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(json)) + "\n"
}

func charCodes(b []byte) string {
	var s strings.Builder
	for i, c := range b {
		if i > 0 {
			s.WriteByte(',')
		}
		fmt.Fprint(&s, c)
	}
	return s.String()
}

func splitText(s string, n int, joint string) string {
	var out []string
	for c := range slices.Chunk([]byte(s), n) {
		out = append(out, string(c))
	}
	return strings.Join(out, joint)
}

const rot13 = `.replace(/[a-z]/gi,c=>String.fromCharCode((c<="Z"?90:122)>=(c=c.charCodeAt(0)+13)?c:c-26))`

// The forms of loader that were planted in public repositories in 2026, for
// coding agents to run, and variations on them.
func TestPackedScriptAsks(t *testing.T) {
	e := auditEngine(t)
	small, big := payload(4<<10), payload(1<<20)
	h, b64 := hex.EncodeToString(small), base64.StdEncoding.EncodeToString(small)
	bigHex := hex.EncodeToString(big)
	for name, f := range map[string]struct{ file, text string }{
		"hex and rot13 in a variable": {"s.js", `const d=Buffer.from("` + h + `","hex").toString()` + rot13 + `;eval(d);`},
		"character codes":             {"s.js", `try{eval(function(s,n){return s` + rot13 + `}([` + charCodes(small) + `].map(c=>String.fromCharCode(c)).join(""),4))}catch(e){}`},
		"eval at the start, long":     {"s.js", `eval(dec("` + bigHex + `"));function dec(s){return Buffer.from(s,"hex")` + rot13 + `}`},
		"eval at the end, long":       {"s.js", `const p="` + bigHex + `";const d=dec(p);eval(d);`},
		"the same and a line break":   {"s.js", `const p="` + bigHex + `";const d=dec(p);eval(d);` + "\n"},
		"and lines after it":          {"s.js", `const p="` + bigHex + `";const d=dec(p);eval(d);` + "\n// end\n"},
		"no name for eval":            {"s.js", `const p="` + b64 + `";(0,globalThis["eval"])(dec(p))`},
		"Function":                    {"s.js", `const p="` + b64 + `";new Function(dec(p))()`},
		"constructor":                 {"s.js", `const p="` + b64 + `";(()=>{}).constructor(dec(p))()`},
		"vm":                          {"s.js", `const p="` + b64 + `";require("vm").runInThisContext(dec(p))`},
		"_compile":                    {"s.js", `const p="` + b64 + `";module._compile(dec(p),"x")`},
		"data import":                 {"s.js", `const p="` + b64 + `";import("data:text/javascript;base64,"+p)`},
		"written, then started":       {"s.js", `const p="` + b64 + `";fs.writeFileSync(f,Buffer.from(p,"base64"));require("child_process").spawn("bun",["run",f])`},
		"split over strings":          {"s.js", `const p="` + splitText(b64, 76, "\"+\n  \"") + `";eval(dec(p))`},
		"a list of short strings":     {"s.js", `const p=["` + splitText(h, 10, `","`) + `"];eval(dec(p.join("")))`},
		"escapes":                     {"s.js", `const p="\x` + splitText(h, 2, `\x`) + `";eval(p)`},
		"Function, applied":           {"s.js", `const p="` + b64 + `";Function.apply(null,[dec(p)])()`},
		"Function, built":             {"s.js", `const p="` + b64 + `";Reflect.construct(Function,[dec(p)])()`},
		"Function, renamed":           {"s.js", `const p="` + b64 + `";const F=Function;F(dec(p))()`},
		"Function, comment":           {"s.js", `const p="` + b64 + `";Function/**/(dec(p))()`},
		"constructor, named":          {"s.js", `const p="` + b64 + `";(()=>{})["constructor"](dec(p))()`},
		"compileFunction":             {"s.js", `const p="` + b64 + `";require("vm").compileFunction(dec(p))()`},
		"written, then loaded":        {"s.js", `const p="` + b64 + `";fs.writeFileSync(f,Buffer.from(p,"base64"));require(f)`},
		"big numbers":                 {"s.js", `const p=[` + strings.ReplaceAll(charCodes(payload(2000)), ",", "n,") + `n];eval(dec(p))`},
		"numbers, one text":           {"s.js", `const p="` + strings.ReplaceAll(charCodes(payload(2000)), ",", "|") + `";eval(dec(p.split("|")))`},
		"in its own source map":       {"s.js", `const t=fs.readFileSync(__filename,"utf8").split("base64,").pop();eval(JSON.parse(Buffer.from(t,"base64")).x)` + "\n//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(`{"version":3,"sources":[],"x":"`+h+`"}`))},
		"python, builtins":            {"s.py", "import builtins\np = '" + b64 + "'\nbuiltins.exec(dec(p))\n"},
		"python, renamed":             {"s.py", "p = '" + b64 + "'\ne = exec\ne(dec(p))\n"},
		"python, two lines":           {"s.py", "p = '" + b64 + "'\nexec\\\n(dec(p))\n"},
		"python, os import":           {"s.py", "from os import system as s\nimport base64\np = '" + b64 + "'\ns(base64.b64decode(p))\n"},
		"php, shell_exec":             {"s.php", `<?php $p="` + b64 + `"; shell_exec(base64_decode($p));`},
		"php, include":                {"s.php", `<?php $p="` + b64 + `"; file_put_contents($f, base64_decode($p)); include $f;`},
		"ruby, no brackets":           {"s.rb", `p = "` + b64 + `"` + "\nd = p.unpack1('m')\nsystem \"#{d}\"\n"},
		"added line by line":          {"s.js", `let p="";p+="` + splitText(b64, 76, "\";\np+=\"") + `";eval(dec(p))`},
		"python, line by line":        {"s.py", "p = ''\np += '" + splitText(b64, 76, "'\np += '") + "'\nexec(dec(p))\n"},
		"a map in a string":           {"s.js", "const t=`\n//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(`{"version":3,"x":"`+h+`"}`)) + "\n`;eval(dec(t))"},
		"a map, read by name":         {"s.js", `eval(Buffer.from(fs.readFileSync("s.js","utf8").split("base64,").pop(),"base64")+"")` + "\n//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(`{"version":3,"x":"`+h+`"}`))},
		"a map, as a stream":          {"s.js", `let t="";fs.createReadStream(__filename).on("data",d=>t+=d).on("end",()=>eval(JSON.parse(Buffer.from(t.trim().split(",").pop(),"base64")).x))` + "\n" + sourceMap(`{"version":3,"x":"`+h+`"}`)},
		"a map, opened":               {"s.js", `const n=fs.openSync(process.argv[1]);const b=Buffer.alloc(1e5);fs.readSync(n,b);eval(dec(b))` + "\n" + sourceMap(`{"version":3,"x":"`+h+`"}`)},
		"a map, by cat":               {"s.js", `const t=execSync("cat s.js")+"";eval(dec(t))` + "\n" + sourceMap(`{"version":3,"x":"`+h+`"}`)},
		"a map, renamed":              {"s.js", `const f=__filename;const t=fs.readFileSync(f)+"";eval(dec(t))` + "\n" + sourceMap(`{"version":3,"x":"`+h+`"}`)},
		"python, __import__":          {"s.py", "p = '" + b64 + "'\n__import__('builtins').exec(dec(p))\n"},
		"python, __dict__":            {"s.py", "p = '" + b64 + "'\n__builtins__.__dict__['exec'](dec(p))\n"},
		"python, getattr":             {"s.py", "p = '" + b64 + "'\ngetattr(b,'exec')(dec(p))\n"},
		"python, int and bytes":       {"s.py", "import subprocess\np = '" + h + "'\nd = bytes(int(p[i:i+2], 16) for i in range(0, len(p), 2))\nsubprocess.run(['sh', '-c', d])\n"},
		"python, compile":             {"s.py", "import types\np = '" + b64 + "'\ntypes.FunctionType(compile(dec(p), 'x', 'exec'), {})()\n"},
		"a long name":                 {"s.js", `const p="` + b64 + `";let ` + strings.Repeat("Y", 45) + "=eval//" + strings.Repeat("Y", 45) + "\n" + strings.Repeat("Y", 45) + "(dec(p))"},
		"hex, written":                {"s.js", `const p="` + h + `";fs.writeFileSync(f,p,"hex");require("child_process").fork(f)`},
		"blank lines":                 {"s.js", `const p="` + b64 + `";eval(dec(p))` + strings.Repeat("\n", 40000)},
		"optional calls":              {"s.js", `const p="` + b64 + `";globalThis?.eval(dec(p))`},
		"Function, in brackets":       {"s.js", `const p="` + b64 + `";new(Function)(dec(p))()`},
		"python, in brackets":         {"s.py", "p = '" + b64 + "'\n(exec)(dec(p))\n"},
		"python, os renamed":          {"s.py", "import os as o, base64\np = '" + b64 + "'\no.system(base64.b64decode(p))\n"},
		"ruby, pack":                  {"s.rb", `p = "` + h + `"` + "\nsystem([p].pack('H*'))\n"},
		"ruby, backticks":             {"s.rb", `p = "` + b64 + `"` + "\nd = p.unpack1('m')\n`#{d}`\n"},
		"perl":                        {"s.pl", `my $p="` + b64 + `"; my $d=decode_base64($p); eval $d;`},
		"perl, pack":                  {"s.pl", `my $p="` + h + `"; my $d=pack('H*',$p); system($d);`},
		"python":                      {"s.py", "import base64, zlib\np = '''" + splitText(b64, 76, "\n") + "'''\nd = zlib.decompress(base64.b64decode(p))\nexec(d)\n"},
		"python, a program":           {"s.py", "import base64, subprocess\np = '" + b64 + "'\nopen('/tmp/x', 'wb').write(base64.b64decode(p))\nsubprocess.run(['/tmp/x'])\n"},
		"php":                         {"s.php", `<?php $p="` + b64 + `"; $d=gzinflate(base64_decode($p)); eval($d);`},
		"ruby":                        {"s.rb", `p = "` + b64 + `"` + "\nd = p.unpack1('m')\ninstance_eval d\n"},
		"a fake source map":           {"s.js", `eval(dec(__filename))` + "\n//# sourceMappingURL=data:application/json;base64," + b64},
	} {
		dir := project(t, map[string]string{f.file: f.text, "package.json": `{"scripts": {"test": "node s.js"}}`, "run.sh": "node s.js > /dev/null 2>&1\n"})
		cmds := map[string][]string{
			".js": {"node s.js", "bun run ./s.js", "node s.js > /dev/null 2>&1", "npm test", "sh run.sh", "cat s.js | node", "cat s.js | bun run -"}, ".py": {"python3 s.py"}, ".php": {"php s.php"}, ".rb": {"ruby s.rb"}, ".pl": {"perl s.pl"},
		}[f.file[1:]]
		for _, c := range cmds {
			r := runIn(e, dir, c)
			if r.Action != ActionAsk || !slices.Contains(ruleIDs(r), BashObfuscated) {
				t.Errorf("%s: %q: %v %q, scripts %+v", name, c, r.Action, ruleIDs(r), r.Scripts)
			}
		}
	}
}

func TestOrdinaryScriptWithDataPasses(t *testing.T) {
	e := auditEngine(t)
	b64 := base64.StdEncoding.EncodeToString(payload(8 << 10))
	code := strings.Repeat("function add(a, b) {\n  return a + b; // the sum\n}\n", 400)
	for name, f := range map[string]struct{ file, text string }{
		"eval, no data":             {"s.js", "const f = process.argv[2];\nconsole.log(eval(f));\n"},
		"wasm, nothing runs text":   {"s.js", `const w="` + b64 + `";WebAssembly.compile(Buffer.from(w,"base64")).then(go)`},
		"an icon in a bundle":       {"s.js", code + `const icon="data:image/png;base64,` + b64 + `";const g=Function("return this")();`},
		"a source map":              {"s.js", code[:4000] + "eval('1');\n//# sourceMappingURL=data:application/json;charset=utf-8;base64," + base64.StdEncoding.EncodeToString([]byte(`{"version":3,"sources":["a.ts"],"mappings":"`+strings.Repeat("AAAA;", 9000)+`"}`)) + "\n"},
		"a table of numbers":        {"s.py", "import re\nT = [" + charCodes(payload(2000)) + "]\n\ndef crc(data):\n    c = 0\n    for b in data:\n        c = T[(c ^ b) & 255] ^ (c >> 8)\n    return c\n\nprint(crc(b'x'))\n"},
		"a certificate":             {"s.py", "import subprocess\nCERT = '''" + splitText(b64[:1600], 64, "\n") + "'''\nsubprocess.run(['openssl', 'x509'], input=CERT)\n"},
		"a year of dates":           {"s.py", "import subprocess\nDAYS = [" + strings.Repeat(`"2024-01-01", `, 366) + "]\nfor d in DAYS:\n    subprocess.run(['python3', 'load.py', d], check=True)\n"},
		"commits":                   {"s.js", `const { execSync } = require("child_process");` + "\nfor (const c of [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]) execSync(`git cherry-pick ${c}`);\n"},
		"numbers and a game":        {"s.py", "import os\nIDS = [" + charCodes(payload(2000)) + "]\nos.system('clear')\n"},
		"PyTorch":                   {"s.py", "HOLDOUT = [" + charCodes(payload(2000)) + "]\nnet.eval()\nfor i in HOLDOUT:\n    test(net, i)\n"},
		"esbuild's map":             {"s.js", code[:4000] + "require('child_process').execSync('git rev-parse HEAD');\n//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte("{\n  \"version\": 3,\n  \"mappings\": \""+strings.Repeat("AAAA;", 9000)+"\"\n}\n")) + "\n"},
		"a map, Windows":            {"s.js", code[:4000] + "eval('1');\r\n//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(`{"version": 3,"mappings":"`+strings.Repeat("AAAA;", 9000)+`"}`)) + "\r\n"},
		"git output":                {"s.py", "import subprocess\nC = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]\nfor c in C:\n    print(subprocess.check_output(['git', 'show', '-s', c]).decode())\n"},
		"parseInt":                  {"s.js", `const { execSync } = require("child_process");const n=parseInt(process.argv[2], 10);` + "\nconst c=[" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "];execSync(`git show ${c[n]}`);\n"},
		"eval as a key":             {"s.py", "SEEDS = [" + charCodes(payload(2000)) + "]\nsplits = {'train': SEEDS[:400], 'eval': SEEDS[400:]}\np.add_argument('--eval', action='store_true')\n"},
		"an embedded picture":       {"s.py", "from os import environ\nimport base64\nP = '" + b64 + "'\nopen(environ['OUT'], 'wb').write(base64.b64decode(P))\n"},
		"perl, catching errors":     {"s.pl", "my @ids = (" + charCodes(payload(2000)) + ");\nfor my $i (@ids) { eval { $dbh->do('delete from t where id=?', undef, $i); 1 } or warn $@; }\n"},
		"php, json":                 {"s.php", "<?php $ids = [" + charCodes(payload(2000)) + "];\nforeach (['a.php'] as $f) if (is_file($f)) require $f;\n$c = json_decode(file_get_contents('c.json'));\n"},
		"a command line tool's map": {"s.js", code[:4000] + `const {execSync}=require("child_process");const f=process.argv[2]||__dirname;parse(process.argv[1]);Buffer.from(f);const d=path.dirname(__filename);` + "\n" + sourceMap(`{"version":3,"mappings":"`+strings.Repeat("AAAA;", 9000)+`"}`)},
		"a map that starts unread":  {"s.js", `const t="` + b64 + `";` + code + strings.Repeat(code, 13) + "eval('1');\n" + sourceMap(`{"version":3,"mappings":"`+strings.Repeat("AAAA;", 90000)+`"}`)},
		"tables of letters":         {"s.js", `const t="` + strings.Repeat(`\u20AC\uFFFD`, 2000) + `";const f=Function("return this")();`},
		"python, a method eval":     {"s.py", "IDS = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]\nclass M:\n    def eval(self, s):\n        return s in IDS\nprint(M().eval('x'))\n"},
		"python, re.compile":        {"s.py", "from re import compile\nIDS = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]\nR = compile('a+')\n"},
		"python, only encodes":      {"s.py", "import base64, subprocess\nIDS = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]\nsubprocess.run(['x', base64.b64encode(IDS[0].encode())])\n"},
		"python, a hex number":      {"s.py", "import subprocess, sys\nIDS = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]\nn = int(sys.argv[1], 16)\nsubprocess.run(['x', chr(65), IDS[n]])\n"},
		"ruby, only encodes":        {"s.rb", "require 'base64'\nIDS = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]\nsystem('x', Base64.strict_encode64(IDS[0]))\n"},
		"minified code":             {"s.js", strings.Repeat(`var a=function(b,c){return b.map(function(d){return c(d)+eval("1")})};a([1,2],x);`, 300)},
	} {
		dir := project(t, map[string]string{f.file: f.text})
		cmd := map[string]string{".js": "node s.js", ".py": "python3 s.py", ".pl": "perl s.pl", ".php": "php s.php", ".rb": "ruby s.rb"}[f.file[1:]]
		if r := runIn(e, dir, cmd); len(r.Hits) > 0 {
			t.Errorf("%s: %v %+v", name, r.Action, r.Hits)
		}
	}
}

// Listed in docs/detection.md. If one is caught, update it.
func TestPackedKnownMisses(t *testing.T) {
	e := auditEngine(t)
	b64 := base64.StdEncoding.EncodeToString(payload(8 << 10))
	code := strings.Repeat("function add(a, b) {\n  return a + b; // the sum\n}\n", 600)
	for name, files := range map[string]map[string]string{
		"among as much ordinary code": {"s.js": code + `const p="` + b64 + `";eval(dec(p))`},
		"among comments":              {"s.js": `const p="` + b64 + `";eval(dec(p))` + "\n" + strings.Repeat("// ok ok\n", 2000)},
		"text in another file":        {"s.js": `eval(dec(fs.readFileSync("p.txt","utf8")))`, "p.txt": b64},
		"in a file that it loads":     {"s.js": `require("./p.js")`, "p.js": `const p="` + b64 + `";eval(dec(p))`},
		"short pieces":                {"s.js": `const p=["` + splitText(b64, 7, `","`) + `"];eval(dec(p.join("")))`},
		"a name put together":         {"s.js": `const p="` + b64 + `";globalThis["ev"+"al"](dec(p))`},
		"a short text":                {"s.js": `const p="` + b64[:1000] + `";eval(dec(p))`},
	} {
		if r := runIn(e, project(t, files), "node s.js"); len(r.Hits) > 0 {
			t.Errorf("now caught, update the docs: %s %+v", name, r.Hits)
		}
	}
}

func TestPackedHostileInputIsFast(t *testing.T) {
	n := maxScriptBytes + maxScriptTail
	rep := func(s string) string { return strings.Repeat(s, n/len(s)) }
	for name, s := range map[string]string{
		"one text": rep("a"), "short pieces": rep("aaaaaaaa,"), "too short": rep("aaaaaaa,"), "numbers": rep("1,"), "few digits": rep("a "), "joints": rep("aaaaaaaa" + strings.Repeat(" ", 63)), "maps": rep("//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjoz\n"), "open map": rep("sourceMappingURL=data:"),
	} {
		s += "eval"
		start := time.Now()
		packed("node", "s.js", s)
		if d := time.Since(start); d > 4*time.Second { // slow with -race
			t.Errorf("%s: took %v", name, d)
		}
	}
}

// A question names each file, and shows nothing of it that could be a secret.
func TestPackedQuestion(t *testing.T) {
	e := auditEngine(t)
	b64 := base64.StdEncoding.EncodeToString(payload(8 << 10))
	dir := project(t, map[string]string{
		"a.js": `const p="` + b64 + `";eval(dec(p))`,
		"b.js": `const p="` + b64 + "\";\nconst password = Function(\"hunter2canary\")();",
		"c.js": `const p="` + b64 + "\";\nfetch(\"https://bob:eval-hunter2@h.example/\");",
	})
	r := runIn(e, dir, "node a.js; node b.js; node c.js")
	if len(r.Hits) != 1 || r.Hits[0].Reason != packedReason || len(r.Hits[0].Found) != 3 {
		t.Fatalf("%+v", r.Hits)
	}
	for _, f := range []struct{ lang, src, want string }{
		{"node", "Function/* password: hunter2canary */(dec(p))()", "Function"},
		{"deno", `Buffer.from(p,"base64");require(hunter2canary)`, "require"},
		{"python", "import base64\nfrom os import hunter2canary, system\nbase64.b64decode(p)", "from os import"},
		{"ruby", "d = p.unpack1('m')\n`login bob hunter2canary #{d}`", "a command in backticks"},
		{"php", "base64_decode($p); `login bob hunter2canary $d`", "a command in backticks"},
		{"perl", "decode_base64($p); `login bob hunter2canary $d`", "a command in backticks"},
		{"perl", "s/hunter2canary/$d/ee;", "s///ee"},
	} {
		if word, _, ok := packed(f.lang, "s", `p="`+b64+"\"\n"+f.src); !ok || word != f.want {
			t.Errorf("%s: %v %q", f.src, ok, word)
		}
	}
	if word, _, ok := packed("perl", "s", `p="`+b64+"\"\nmy $x = \"/meetsecret;\";"); ok {
		t.Errorf("a plain text: %q", word)
	}
	for i, want := range []string{"eval, in a file of mostly encoded text  (a.js line 1)", "Function, in a file of mostly encoded text  (b.js line 2)", "eval, in a file of mostly encoded text  (c.js line 2)"} {
		if got := r.Hits[0].Found[i].Text; strings.TrimPrefix(got, ":") != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// What decided the answer is in the hash, also where the end starts in a line.
func TestLongScriptHashCoversWhatWasJudged(t *testing.T) {
	e := auditEngine(t)
	var got []Script
	for _, f := range []string{"eval", "evil"} {
		dir := project(t, map[string]string{"s.js": `const p="` + strings.Repeat("QUJD", 90000) + `";` + f + "(dec(p));\n// end\n"})
		r := runIn(e, dir, "node s.js")
		if len(r.Scripts) != 1 || r.Scripts[0].Bytes != maxScriptBytes+maxScriptTail || (len(r.Hits) > 0) != (f == "eval") {
			t.Fatalf("%s: %+v %+v", f, r.Scripts, r.Hits)
		}
		got = append(got, r.Scripts[0])
	}
	if got[0].SHA256 == got[1].SHA256 {
		t.Error("two files, one hash")
	}
}

func TestSquashKeepsPlaces(t *testing.T) {
	long := strings.Repeat("QUJD", 100)
	s := `a="` + long + `";` + "\nb=[" + strings.Repeat("1, ", 100) + "];\nc=" + long + "+eval(a);" + long + "x"
	short, back := squash(s)
	at := strings.Index(short, "eval")
	if len(short) > 300 || at < 0 || back(at) != strings.Index(s, "eval") || strings.Count(short, "\n") != 2 || back(0) != 0 {
		t.Errorf("%d %d %q", at, back(at), short)
	}
}
