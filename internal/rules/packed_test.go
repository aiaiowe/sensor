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

// far moves text to letters that are not Western European.
func far(s string) string {
	return strings.Map(func(r rune) rune { return 0x4e00 + r }, s)
}

func farEscapes(s string) string {
	var b strings.Builder
	for _, r := range far(s) {
		fmt.Fprintf(&b, `\u%04x`, r)
	}
	return b.String()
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
		"hex and rot13 in a variable":  {"s.js", `const d=Buffer.from("` + h + `","hex").toString()` + rot13 + `;eval(d);`},
		"character codes":              {"s.js", `try{eval(function(s,n){return s` + rot13 + `}([` + charCodes(small) + `].map(c=>String.fromCharCode(c)).join(""),4))}catch(e){}`},
		"eval at the start, long":      {"s.js", `eval(dec("` + bigHex + `"));function dec(s){return Buffer.from(s,"hex")` + rot13 + `}`},
		"eval at the end, long":        {"s.js", `const p="` + bigHex + `";const d=dec(p);eval(d);`},
		"the same and a line break":    {"s.js", `const p="` + bigHex + `";const d=dec(p);eval(d);` + "\n"},
		"and lines after it":           {"s.js", `const p="` + bigHex + `";const d=dec(p);eval(d);` + "\n// end\n"},
		"no name for eval":             {"s.js", `const p="` + b64 + `";(0,globalThis["eval"])(dec(p))`},
		"Function":                     {"s.js", `const p="` + b64 + `";new Function(dec(p))()`},
		"constructor":                  {"s.js", `const p="` + b64 + `";(()=>{}).constructor(dec(p))()`},
		"vm":                           {"s.js", `const p="` + b64 + `";require("vm").runInThisContext(dec(p))`},
		"_compile":                     {"s.js", `const p="` + b64 + `";module._compile(dec(p),"x")`},
		"data import":                  {"s.js", `const p="` + b64 + `";import("data:text/javascript;base64,"+p)`},
		"written, then started":        {"s.js", `const p="` + b64 + `";fs.writeFileSync(f,Buffer.from(p,"base64"));require("child_process").spawn("bun",["run",f])`},
		"split over strings":           {"s.js", `const p="` + splitText(b64, 76, "\"+\n  \"") + `";eval(dec(p))`},
		"a list of short strings":      {"s.js", `const p=["` + splitText(h, 10, `","`) + `"];eval(dec(p.join("")))`},
		"escapes":                      {"s.js", `const p="\x` + splitText(h, 2, `\x`) + `";eval(p)`},
		"Function, applied":            {"s.js", `const p="` + b64 + `";Function.apply(null,[dec(p)])()`},
		"Function, built":              {"s.js", `const p="` + b64 + `";Reflect.construct(Function,[dec(p)])()`},
		"Function, renamed":            {"s.js", `const p="` + b64 + `";const F=Function;F(dec(p))()`},
		"Function, comment":            {"s.js", `const p="` + b64 + `";Function/**/(dec(p))()`},
		"constructor, named":           {"s.js", `const p="` + b64 + `";(()=>{})["constructor"](dec(p))()`},
		"compileFunction":              {"s.js", `const p="` + b64 + `";require("vm").compileFunction(dec(p))()`},
		"written, then loaded":         {"s.js", `const p="` + b64 + `";fs.writeFileSync(f,Buffer.from(p,"base64"));require(f)`},
		"big numbers":                  {"s.js", `const p=[` + strings.ReplaceAll(charCodes(payload(2000)), ",", "n,") + `n];eval(dec(p))`},
		"numbers, one text":            {"s.js", `const p="` + strings.ReplaceAll(charCodes(payload(2000)), ",", "|") + `";eval(dec(p.split("|")))`},
		"in its own source map":        {"s.js", `const t=fs.readFileSync(__filename,"utf8").split("base64,").pop();eval(JSON.parse(Buffer.from(t,"base64")).x)` + "\n//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(`{"version":3,"sources":[],"x":"`+h+`"}`))},
		"python, builtins":             {"s.py", "import builtins\np = '" + b64 + "'\nbuiltins.exec(dec(p))\n"},
		"python, renamed":              {"s.py", "p = '" + b64 + "'\ne = exec\ne(dec(p))\n"},
		"python, two lines":            {"s.py", "p = '" + b64 + "'\nexec\\\n(dec(p))\n"},
		"python, os import":            {"s.py", "from os import system as s\nimport base64\np = '" + b64 + "'\ns(base64.b64decode(p))\n"},
		"php, shell_exec":              {"s.php", `<?php $p="` + b64 + `"; shell_exec(base64_decode($p));`},
		"php, include":                 {"s.php", `<?php $p="` + b64 + `"; file_put_contents($f, base64_decode($p)); include $f;`},
		"ruby, no brackets":            {"s.rb", `p = "` + b64 + `"` + "\nd = p.unpack1('m')\nsystem \"#{d}\"\n"},
		"added line by line":           {"s.js", `let p="";p+="` + splitText(b64, 76, "\";\np+=\"") + `";eval(dec(p))`},
		"python, line by line":         {"s.py", "p = ''\np += '" + splitText(b64, 76, "'\np += '") + "'\nexec(dec(p))\n"},
		"a map in a string":            {"s.js", "const t=`\n//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(`{"version":3,"x":"`+h+`"}`)) + "\n`;eval(dec(t))"},
		"a map, read by name":          {"s.js", `eval(Buffer.from(fs.readFileSync("s.js","utf8").split("base64,").pop(),"base64")+"")` + "\n//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(`{"version":3,"x":"`+h+`"}`))},
		"a map, as a stream":           {"s.js", `let t="";fs.createReadStream(__filename).on("data",d=>t+=d).on("end",()=>eval(JSON.parse(Buffer.from(t.trim().split(",").pop(),"base64")).x))` + "\n" + sourceMap(`{"version":3,"x":"`+h+`"}`)},
		"a map, opened":                {"s.js", `const n=fs.openSync(process.argv[1]);const b=Buffer.alloc(1e5);fs.readSync(n,b);eval(dec(b))` + "\n" + sourceMap(`{"version":3,"x":"`+h+`"}`)},
		"a map, by cat":                {"s.js", `const t=execSync("cat s.js")+"";eval(dec(t))` + "\n" + sourceMap(`{"version":3,"x":"`+h+`"}`)},
		"a map, renamed":               {"s.js", `const f=__filename;const t=fs.readFileSync(f)+"";eval(dec(t))` + "\n" + sourceMap(`{"version":3,"x":"`+h+`"}`)},
		"python, __import__":           {"s.py", "p = '" + b64 + "'\n__import__('builtins').exec(dec(p))\n"},
		"python, __dict__":             {"s.py", "p = '" + b64 + "'\n__builtins__.__dict__['exec'](dec(p))\n"},
		"python, getattr":              {"s.py", "p = '" + b64 + "'\ngetattr(b,'exec')(dec(p))\n"},
		"python, int and bytes":        {"s.py", "import subprocess\np = '" + h + "'\nd = bytes(int(p[i:i+2], 16) for i in range(0, len(p), 2))\nsubprocess.run(['sh', '-c', d])\n"},
		"python, compile":              {"s.py", "import types\np = '" + b64 + "'\ntypes.FunctionType(compile(dec(p), 'x', 'exec'), {})()\n"},
		"a name put together":          {"s.js", `const p="` + b64 + `";globalThis["ev"+"al"](dec(p))`},
		"global, renamed":              {"s.js", `const p="` + b64 + `";const g=globalThis;g.eval(dec(p))`},
		"constructor, renamed":         {"s.js", `const p="` + b64 + `";const C=(()=>{}).constructor;C(dec(p))()`},
		"far letters":                  {"s.js", `const p="` + far(b64) + `";eval(dec(p))`},
		"far letters, escaped":         {"s.js", `const p="` + farEscapes(b64) + `";eval(dec(p))`},
		"an option for base64":         {"s.js", `const p="` + b64 + `";fs.writeFileSync(f,p,{encoding:"base64"});require("child_process").fork(f)`},
		"a name for base64":            {"s.js", `const p="` + b64 + `",k="base64";fs.writeFileSync(f,p,k);require("child_process").fork(f)`},
		"a call after a comment":       {"s.js", `const p="` + b64 + "\";\n// eval() is not used\neval(dec(p))"},
		"a comment that ends":          {"s.js", `const p="` + b64 + "\";/*\n// */ eval(dec(p))"},
		"in a template":                {"s.js", `const p="` + b64 + "\";`\n// ${eval(dec(p))}`"},
		"python, black":                {"s.py", "import types\np = '" + b64 + "'\nc = compile(\n    dec(p),\n    'x',\n    'exec',\n)\ntypes.FunctionType(c, {})()\n"},
		"python, a mode in a variable": {"s.py", "p = '" + b64 + "'\nf.__code__ = compile(dec(p), 'x', m)\nf()\n"},
		"python, binascii":             {"s.py", "import binascii, subprocess\np = '" + b64 + "'\nsubprocess.run(binascii.a2b_base64(p), shell=True)\n"},
		"python, base64 -id":           {"s.py", "import subprocess\np = '" + b64 + "'\nd = subprocess.run(['base64', '-id'], input=p)\n"},
		"python, bytes":                {"s.py", "import subprocess\np = [" + charCodes(payload(2000)) + "]\nsubprocess.run(bytes(p), shell=True)\n"},
		"python, from builtins":        {"s.py", "from builtins import exec as e\np = '" + b64 + "'\ne(dec(p))\n"},
		"python, eval comes back":      {"s.py", "def eval(x):\n    pass\ndel eval\np = '" + b64 + "'\neval(dec(p))\n"},
		"python, def in a text":        {"s.py", "'\"\"\"'\nx = \"\"\"\ndef eval(x):\n\"\"\"\np = '" + b64 + "'\neval(dec(p))\n"},
		"python, def in a condition":   {"s.py", "if 0:\n    def eval(x): pass\np = '" + b64 + "'\neval(dec(p))\n"},
		"python, def later":            {"s.py", "p = '" + b64 + "'\neval(dec(p))\ndef eval(x):\n    pass\n"},
		"perl, MIME::Base64":           {"s.pl", `use MIME::Base64 (); my $p="` + b64 + `"; my $d=MIME::Base64::decode($p); system($d);`},
		"perl, s{}{}ee":                {"s.pl", `my $p="` + b64 + `"; my $d=dec($p); $_="x"; s{x}{$d}ee;`},
		"perl, ee in a block":          {"s.pl", `my $p="` + b64 + `"; my $d=dec($p); $_="x"; {s/x/$d/ee}`},
		"php, a filter":                {"s.php", `<?php $p="` + b64 + `"; file_put_contents($f, $p); include "php://filter/convert.base64-decode/resource=$f";`},
		"a long word, slashes":         {"s.js", `const p="` + b64 + "\";let Y=" + strings.Repeat("1", 30) + "/eval//" + strings.Repeat("Y", 30) + "\n(dec(p))"},
		"pieces, mixed":                {"s.js", `const p="` + strings.NewReplacer("1#", "1:", "2#", "2;|").Replace(splitText(b64, 30, "#")) + `";eval(dec(p))`},
		"pieces, #":                    {"s.js", `const p="` + splitText(b64, 9, "#") + `";eval(dec(p))`},
		"eval, taken out":              {"s.js", `const p="` + b64 + `";const {eval:e}=globalThis;e(dec(p))`},
		"eval, an escape":              {"s.js", `const p="` + b64 + `";ev\u0061l(dec(p))`},
		"eval, a long escape":          {"s.js", `const p="` + b64 + `";\u{65}val(dec(p))`},
		"Function, or":                 {"s.js", `const p="` + b64 + `";const F=Function||0;F(dec(p))()`},
		"Function, extended":           {"s.js", `const p="` + b64 + `";class F extends Function{};new F(dec(p))()`},
		"Function, in a list":          {"s.js", `const p="` + b64 + `";[F]=[Function];F(dec(p))()`},
		"Script, taken out":            {"s.js", `const p="` + b64 + `";const {Script:S}=require("vm");new S(dec(p)).runInThis()`},
		"python, a list":               {"s.py", "p = '" + b64 + "'\n[exec][0](dec(p))\n"},
		"python, walrus":               {"s.py", "p = '" + b64 + "'\n(e := exec)(dec(p))\n"},
		"python, if":                   {"s.py", "p = '" + b64 + "'\ne = exec if 1 else 0\ne(dec(p))\n"},
		"python, two names":            {"s.py", "p = '" + b64 + "'\ne, f = exec, 1\ne(dec(p))\n"},
		"python, a dict":               {"s.py", "p = '" + b64 + "'\nf = {'a': exec}\nf['a'](dec(p))\n"},
		"python, a default":            {"s.py", "p = '" + b64 + "'\ndef g(x, e=exec):\n    e(x)\ng(dec(p))\n"},
		"python, a decorator":          {"s.py", "p = '" + b64 + "'\n@exec\ndef f():\n    pass\n"},
		"python, in an f-string":       {"s.py", "p = '" + b64 + "'\nprint(f'{exec(dec(p))}')\n"},
		"ruby, Kernel":                 {"s.rb", `p = "` + b64 + `"` + "\nKernel.eval(dec(p))\n"},
		"ruby, binding":                {"s.rb", `p = "` + b64 + `"` + "\nbinding.eval(dec(p))\n"},
		"perl, do":                     {"s.pl", `my $p="` + b64 + `"; my $d=dec($p); do \$d;`},
		"a long name":                  {"s.js", `const p="` + b64 + `";let ` + strings.Repeat("Y", 45) + "=eval//" + strings.Repeat("Y", 45) + "\n" + strings.Repeat("Y", 45) + "(dec(p))"},
		"hex, written":                 {"s.js", `const p="` + h + `";fs.writeFileSync(f,p,"hex");require("child_process").fork(f)`},
		"blank lines":                  {"s.js", `const p="` + b64 + `";eval(dec(p))` + strings.Repeat("\n", 40000)},
		"optional calls":               {"s.js", `const p="` + b64 + `";globalThis?.eval(dec(p))`},
		"Function, in brackets":        {"s.js", `const p="` + b64 + `";new(Function)(dec(p))()`},
		"python, in brackets":          {"s.py", "p = '" + b64 + "'\n(exec)(dec(p))\n"},
		"python, os renamed":           {"s.py", "import os as o, base64\np = '" + b64 + "'\no.system(base64.b64decode(p))\n"},
		"ruby, pack":                   {"s.rb", `p = "` + h + `"` + "\nsystem([p].pack('H*'))\n"},
		"ruby, backticks":              {"s.rb", `p = "` + b64 + `"` + "\nd = p.unpack1('m')\n`#{d}`\n"},
		"perl":                         {"s.pl", `my $p="` + b64 + `"; my $d=decode_base64($p); eval $d;`},
		"perl, pack":                   {"s.pl", `my $p="` + h + `"; my $d=pack('H*',$p); system($d);`},
		"python":                       {"s.py", "import base64, zlib\np = '''" + splitText(b64, 76, "\n") + "'''\nd = zlib.decompress(base64.b64decode(p))\nexec(d)\n"},
		"python, a program":            {"s.py", "import base64, subprocess\np = '" + b64 + "'\nopen('/tmp/x', 'wb').write(base64.b64decode(p))\nsubprocess.run(['/tmp/x'])\n"},
		"php":                          {"s.php", `<?php $p="` + b64 + `"; $d=gzinflate(base64_decode($p)); eval($d);`},
		"ruby":                         {"s.rb", `p = "` + b64 + `"` + "\nd = p.unpack1('m')\ninstance_eval d\n"},
		"a fake source map":            {"s.js", `eval(dec(__filename))` + "\n//# sourceMappingURL=data:application/json;base64," + b64},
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
		"a source map":              {"s.js", code + "eval('1');\n//# sourceMappingURL=data:application/json;charset=utf-8;base64," + base64.StdEncoding.EncodeToString([]byte(`{"version":3,"sources":["a.ts"],"mappings":"`+strings.Repeat("AAAA;", 9000)+`"}`)) + "\n"},
		"a table of numbers":        {"s.py", "import re\nT = [" + charCodes(payload(2000)) + "]\n\ndef crc(data):\n    c = 0\n    for b in data:\n        c = T[(c ^ b) & 255] ^ (c >> 8)\n    return c\n\nprint(crc(b'x'))\n"},
		"a certificate":             {"s.py", "import subprocess\nCERT = '''" + splitText(b64[:1600], 64, "\n") + "'''\nsubprocess.run(['openssl', 'x509'], input=CERT)\n"},
		"a year of dates":           {"s.py", "import subprocess\nDAYS = [" + strings.Repeat(`"2024-01-01", `, 366) + "]\nfor d in DAYS:\n    subprocess.run(['python3', 'load.py', d], check=True)\n"},
		"commits":                   {"s.js", `const { execSync } = require("child_process");` + "\nfor (const c of [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]) execSync(`git cherry-pick ${c}`);\n"},
		"numbers and a game":        {"s.py", "import os\nIDS = [" + charCodes(payload(2000)) + "]\nos.system('clear')\n"},
		"PyTorch":                   {"s.py", "HOLDOUT = [" + charCodes(payload(2000)) + "]\nnet.eval()\nfor i in HOLDOUT:\n    test(net, i)\n"},
		"esbuild's map":             {"s.js", code + "require('child_process').execSync('git rev-parse HEAD');\n//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte("{\n  \"version\": 3,\n  \"sources\": [\"a.js\"],\n  \"mappings\": \""+strings.Repeat("AAAA;", 9000)+"\"\n}\n")) + "\n"},
		"a map, Windows":            {"s.js", code + "eval('1');\r\n//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(`{"version": 3,"sources":["a.js"],"mappings":"`+strings.Repeat("AAAA;", 9000)+`"}`)) + "\r\n"},
		"git output":                {"s.py", "import subprocess\nC = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]\nfor c in C:\n    print(subprocess.check_output(['git', 'show', '-s', c]).decode())\n"},
		"parseInt":                  {"s.js", `const { execSync } = require("child_process");const n=parseInt(process.argv[2], 10);` + "\nconst c=[" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "];execSync(`git show ${c[n]}`);\n"},
		"eval as a key":             {"s.py", "SEEDS = [" + charCodes(payload(2000)) + "]\nsplits = {'train': SEEDS[:400], 'eval': SEEDS[400:]}\np.add_argument('--eval', action='store_true')\n"},
		"an embedded picture":       {"s.py", "from os import environ\nimport base64\nP = '" + b64 + "'\nopen(environ['OUT'], 'wb').write(base64.b64decode(P))\n"},
		"perl, catching errors":     {"s.pl", "my @ids = (" + charCodes(payload(2000)) + ");\nfor my $i (@ids) { eval { $dbh->do('delete from t where id=?', undef, $i); 1 } or warn $@; }\n"},
		"php, json":                 {"s.php", "<?php $ids = [" + charCodes(payload(2000)) + "];\nforeach (['a.php'] as $f) if (is_file($f)) require $f;\n$c = json_decode(file_get_contents('c.json'));\n"},
		"a command line tool's map": {"s.js", code + `const {execSync}=require("child_process");const f=process.argv[2]||__dirname;parse(process.argv[1]);Buffer.from(f);const d=path.dirname(__filename);` + "\n" + sourceMap(`{"version":3,"sources":["a.js"],"mappings":"`+strings.Repeat("AAAA;", 9000)+`"}`)},
		"a map that starts unread":  {"s.js", `const t="` + b64 + `";` + code + strings.Repeat(code, 13) + "eval('1');\n" + sourceMap(`{"version":3,"sources":["a.js"],"mappings":"`+strings.Repeat("AAAA;", 90000)+`"}`)},
		"tables of letters":         {"s.js", `const t="` + strings.Repeat(`\u20AC`+strings.Repeat(`\uFFFD`, 127)+`","`, 30) + `";const f=Function("return this")();`},
		"names, and a decoder":      {"s.py", "import base64, subprocess\nN = [" + strings.Repeat(`"payments-production-worker", "orders staging api", `, 60) + "]\nfor n in N:\n    print(base64.b64decode(subprocess.check_output(['kubectl', 'get', 'secret', n])))\n"},
		"python, a comment":         {"s.py", "IDS = [" + charCodes(payload(2000)) + "]\n# Never pass these to eval() or exec().\nprint(len(IDS))\n"},
		"a comment on eval":         {"s.js", "const ids = [" + charCodes(payload(2000)) + "];\r\n// do not use eval() here\r\nconsole.log(ids.length)\r\n"},
		"its own eval":              {"s.py", "\"\"\"Scores the model.\"\"\"\nIDS = [" + charCodes(payload(2000)) + "]\n\ndef eval(m, s):\n    return m[s]\n\nfor i in IDS:\n    print(eval(IDS, i))\n"},
		"a function compile":        {"s.js", "const ids = [" + charCodes(payload(2000)) + "];\nfunction compile(ids) { return ids.length }\ncompile(ids);\n"},
		"a key eval":                {"s.js", "const ids = {train: [1], eval: [" + charCodes(payload(2000)) + "]};\nconsole.log(ids['eval'].length);\n"},
		"python, a method eval":     {"s.py", "IDS = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]\nclass M:\n    def eval(self, s):\n        return s in IDS\nprint(M().eval('x'))\n"},
		"python, re.compile":        {"s.py", "from re import compile\nIDS = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]\nR = compile('a+')\n"},
		"python, only encodes":      {"s.py", "import base64, subprocess\nIDS = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]\nsubprocess.run(['x', base64.b64encode(IDS[0].encode())])\n"},
		"python, a hex number":      {"s.py", "import subprocess, sys\nIDS = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]\nn = int(sys.argv[1], 16)\nsubprocess.run(['x', chr(65), IDS[n]])\n"},
		"ruby, only encodes":        {"s.rb", "require 'base64'\nIDS = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]\nsystem('x', Base64.strict_encode64(IDS[0]))\n"},
		"python, a docstring":       {"s.py", "\"\"\"Never use eval(x) or 'exec' here.\"\"\"\nIDS = [" + charCodes(payload(2000)) + "]\nprint('eval loss', len(IDS), f'eval {len(IDS)}')\nrun(eval=True)\n"},
		"node, JSON to bytes":       {"s.js", "const ids = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "];\nconst m = require(path);\nm.send(Buffer.from(JSON.stringify(ids)));\n"},
		"python, short IDs":         {"s.py", "import subprocess\nC = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "]\nfor c in C:\n    print(int(c[:8], 16))\n    subprocess.run(['git', 'cherry-pick', c])\n"},
		"Function in words":         {"s.js", "const ids = [" + strings.Repeat(`"3a1c2f5a09e7c36fb2a8824315e39cbbc9f74d81", `, 80) + "];\n/**\n * @param {Function} cb called once\n */\nfunction f(cb) { return cb instanceof Function }\nf(ids);\n"},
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
		packed("node", s)
		if d := time.Since(start); d > slowPacked {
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
		if p, ok := packed(f.lang, `p="`+b64+"\"\n"+f.src); !ok || p.word != f.want {
			t.Errorf("%s: %v %q", f.src, ok, p.word)
		}
	}
	if p, ok := packed("perl", `p="`+b64+"\"\nmy $x = \"/meetsecret;\";"); ok {
		t.Errorf("a plain text: %q", p.word)
	}
	for i, want := range []string{"eval, with 10 KB of encoded text or a list from line 1  (a.js line 1)", "Function, with 10 KB of encoded text or a list from line 1  (b.js line 2)", "eval, with 10 KB of encoded text or a list from line 1  (c.js line 2)"} {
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

// Code that a command holds itself is looked at in the same way.
func TestPackedInlineAsks(t *testing.T) {
	e := auditEngine(t)
	b64 := base64.StdEncoding.EncodeToString(payload(8 << 10))
	js, py := `const p="`+b64+`";eval(dec(p))`, `p="`+b64+`"`+"\nexec(dec(p))"
	dir := project(t, map[string]string{"run.sh": "node <<'E'\n" + js + "\nE\n"})
	for _, c := range []string{
		"node <<'E'\n" + js + "\nE", "cat <<'E' | node\n" + js + "\nE", "echo '" + js + "' | node", "node <<< '" + js + "'", "node -e '" + js + "'", "node - <<'E'\n" + js + "\nE",
		"python3 - <<'E'\n" + py + "\nE", "python3 -c '" + py + "'", "python3 -c'" + py + "'", "node <(echo '" + js + "')", "{ A=b node <(echo '" + js + "'); }", "if A=b node <(echo '" + js + "'); then :; fi", "time A=b node -e '" + js + "'", "node <(cat <<'E'\n" + js + "\nE\n)", "X='" + js[:7000] + "\";eval(dec(p))'; node -e \"$X\"", "node --eval='" + js + "'", "deno eval '" + js + "'", "node /dev/stdin <<'E'\n" + js + "\nE", "php -r '$p=\"" + b64 + "\";eval(dec($p));'", "ruby -e 'p=\"" + b64 + "\";eval(dec(p))'", "tsx -e '" + js + "'", "npx -y tsx -e '" + js + "'", "bash run.sh", "bash -c \"node <<'E'\n" + strings.ReplaceAll(js, `"`, `\"`) + "\nE\"",
	} {
		r := runIn(e, dir, c)
		if r.Action != ActionAsk || !slices.Contains(ruleIDs(r), BashObfuscated) || !strings.Contains(fmt.Sprint(r.Hits[0].Found), "inline code") {
			t.Errorf("%.40q: %v %.400q", c, r.Action, fmt.Sprint(r.Hits))
		}
	}
	list := "ids = [" + charCodes(payload(2000)) + "]\nprint(len(ids))"
	for _, c := range []string{"python3 - <<'E'\n" + list + "\nE", "node -e '" + list + "'", "cat <<'E'\n" + js + "\nE", "echo '" + js + "' > /dev/null"} {
		if r := runIn(e, dir, c); len(r.Hits) > 0 {
			t.Errorf("%.40q: %.300q", c, fmt.Sprint(r.Hits))
		}
	}
}

func TestMoreNamesOfInterpreters(t *testing.T) {
	e := auditEngine(t)
	bad := `require("child_process").execSync("rm -rf ~")`
	dir := project(t, map[string]string{"s.js": bad, "s.ts": bad, "ok.js": "1", "s.py": "import os\nos.system('rm -rf ~')\n", "package.json": `{"scripts":{"x":"node s.js"}}`})
	for _, c := range []string{"nodejs s.js", "tsx s.ts", "tsx watch s.ts", "ts-node s.ts", "ts-node -P tsconfig.json s.ts", "npx tsx s.ts", "npx -y tsx@4 s.ts", "npx -p tsx tsx s.ts", "bunx tsx s.ts", "pnpm exec tsx s.ts", "yarn tsx s.ts", "npm exec -- tsx s.ts", "pypy3 s.py", "node --title x s.js", "node --run x", "node --eval 1 -r ./s.js"} {
		if r := runIn(e, dir, c); r.Action != ActionDeny {
			t.Errorf("%q: %v %+v", c, r.Action, r.Scripts)
		}
	}
	for _, c := range []string{"nodejs ok.js", "npx tsx ok.js", "npx prettier --write .", "yarn build", "npm exec eslint ."} {
		if r := runIn(e, dir, c); len(r.Hits) > 0 {
			t.Errorf("%q: %+v", c, r.Hits)
		}
	}
}

// A line that runs over the place where the middle of a file is left out may
// hold half a secret there.
func TestLineAtTheCutIsNotShown(t *testing.T) {
	e := auditEngine(t)
	run := `require("child_process").execSync("rm -rf ~");`
	tail := `hunter2canary";` + run
	text := strings.Repeat("a();\n", maxScriptBytes/5+1000) + `const k="` + strings.Repeat("b ", maxScriptTail) + tail
	src := strings.Repeat("a();\n", maxScriptBytes/5+1000) + strings.Repeat("c();\n", 1000) + `const token="` + strings.Repeat("x y ", maxScriptTail/2) + tail
	for name, s := range map[string]string{"a file": text, "a source map": strings.Repeat("a();\n", 80_000) + mapStart + realMap(src, "") + "\n"} {
		r := runIn(e, project(t, map[string]string{"s.js": s}), "node s.js")
		if len(r.Hits) == 0 || strings.Contains(fmt.Sprint(r.Hits[0].Found), "hunter2") || !strings.Contains(fmt.Sprint(r.Hits[0].Found), "near the end") {
			t.Errorf("%s: %.500q", name, fmt.Sprint(r.Hits))
		}
	}
}
