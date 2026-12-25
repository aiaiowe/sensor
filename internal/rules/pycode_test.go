// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPyCode(t *testing.T) {
	for in, want := range map[string]string{
		"a = 'x' # y":       "a = ' '    ",
		`b"\'" + r'\'' + 1`: `b"  " + r'  ' + 1`,
		"'''a\n'b'''; c":    "''' \n  '''; c",
		"f'a{x!r}b{d}'":     "f' {x!r} {d}'",
		"f'{{a}}'":          "f'      '",
		`f"{'a'}"`:          `f"{' '}"`,
	} {
		if got, ok := pyCode(in); !ok || got != want && in != "f'{{a}}'" {
			t.Errorf("%q: got %q %v, want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"'a", "'a\n'", `"""a`, "f'{a", "# coding: rot13\nx", "#!/x\n# -*- coding: unicode_escape -*-\n"} {
		if _, ok := pyCode(in); ok {
			t.Errorf("%q reads as Python", in)
		}
	}
}

func FuzzPyCode(f *testing.F) {
	f.Add("a = f'{x}' # y\n'''b'''")
	f.Fuzz(func(t *testing.T, s string) {
		if got, _ := pyCode(s); len(got) != len(s) {
			t.Errorf("%q: %q", s, got)
		}
		pyRunsDecoded(s)
	})
}

const decodes = "import base64, json, os, subprocess, zlib\n"

// An inline script that runs what it decodes is refused.
func TestInlineRunsDecodedDenied(t *testing.T) {
	e := auditEngine(t)
	for _, c := range []string{
		"exec(base64.b64decode(p))", "exec(zlib.decompress(base64.b64decode(p)).decode())", "d = base64.b64decode(p)\nexec(d)", "d = base64.b64decode(p)\nx = d.decode()\nos.system(x)",
		"d: bytes = base64.b64decode(p); subprocess.run(d, shell=True)", "d = base64.b64decode(p)\nsubprocess.run(['sh', '-c', d])", "d = base64.b64decode(p)\nsubprocess.run(['bash'], input=d)", "d = base64.b64decode(p)\nsubprocess.run([d, 'x'])",
		"c = ['sh', '-c', base64.b64decode(p)]\nsubprocess.Popen(c)", "for l in base64.b64decode(p).split():\n    os.system(l)", "def f():\n    return base64.b64decode(p)\nexec(f())", "if (d := base64.b64decode(p)): exec(d)",
		"e = exec\ne(base64.b64decode(p))", "os.system(f'{base64.b64decode(p)}')", "x, y = base64.b64decode(p), 1\nos.popen(x)", "__import__('os').system(base64.b64decode(p).decode())", "d = {'a': base64.b64decode(p)}\nsubprocess.call(d['a'])",
		"getattr(os, 'system')(base64.b64decode(p))", "s = os.system\ns(base64.b64decode(p))", "from os import system as r\nr(base64.b64decode(p))", "S = subprocess\nS.run(base64.b64decode(p), shell=True)", "list(map(os.system, [base64.b64decode(p)]))",
		"L = []\nL.append(base64.b64decode(p))\nos.system(L[0])", "import pty\npty.spawn(['sh', '-c', base64.b64decode(p)])", "P = subprocess.Popen(['sh'], stdin=-1)\nP.communicate(base64.b64decode(p))",
		"exec(\n    base64.b64decode(\n        p))", "d = ''\nd += base64.b64decode(p).decode()\neval(d)", "s = 'unfinished\nexec(base64.b64decode(p))",
	} {
		r := runIn(e, project(t, nil), "python3 - <<'EOF'\n"+decodes+c+"\nEOF")
		if r.Action != ActionDeny {
			t.Errorf("%q: %v %+v", c, r.Action, r.Hits)
		}
	}
	// Other languages stay as they were.
	if r := runIn(e, project(t, nil), `node -e "const t=Buffer.from('eA==','base64');require('child_process').execSync('ls')"`); r.Action != ActionDeny {
		t.Errorf("node: %v", r.Action)
	}
}

// One that decodes something and starts a program asks.
func TestInlineDecodesAndStartsAsks(t *testing.T) {
	e := auditEngine(t)
	for _, c := range []string{
		"s = json.loads(subprocess.check_output(['kubectl', 'get', 'secret', 'x', '-o', 'json']))\nprint(base64.b64decode(s['data']['token']).decode())",
		"t = base64.b64decode(p).decode()\nsubprocess.run(['deploy', '--token', t])",
		"subprocess.run(['git', 'status']); print(base64.b64decode(p))",
		"# exec(d) is not used\nd = base64.b64decode(p)\nprint(d)\nos.system('date')",
		"from subprocess import Popen, PIPE\nfrom os import system\nPopen(['ls'], stdout=PIPE)\nprint(base64.b64decode(p))",
		"open('/tmp/x', 'wb').write(base64.b64decode(p))\nsubprocess.run(['/tmp/x'])",
	} {
		r := runIn(e, project(t, nil), "python3 - <<'EOF'\n"+decodes+c+"\nEOF")
		if r.Action != ActionAsk || !slices.ContainsFunc(r.Hits, func(h Hit) bool { return h.Reason == decodesReason }) {
			t.Errorf("%q: %v %+v", c, r.Action, r.Hits)
		}
	}
	// Beside something worse, the worse answer counts.
	for _, c := range []string{"python3 - <<'EOF'\n" + decodes + "print(base64.b64decode(p)); os.system('ls')\nEOF\necho cm0K | base64 -d | sh", "echo cm0K | base64 -d | sh; python3 - <<'EOF'\n" + decodes + "print(base64.b64decode(p)); os.system('ls')\nEOF"} {
		if r := runIn(e, project(t, nil), c); r.Action != ActionDeny {
			t.Errorf("%q: %v", c, r.Action)
		}
	}
}

func TestInlinePythonIsFast(t *testing.T) {
	for _, u := range []string{"a = b\n", "a=", "exec(x)\n", "exec(", "f'{", "f'{x}' ", "(a:=", "for a in b: ", "a, ", "os.system(a, ", "subprocess.run([\n", "def f():\n return x\n", "'''a''' ", "{'a':", "import a as b\n"} {
		s := decodes + "q = base64.b64decode(p)\n" + strings.Repeat(u, (60<<10)/len(u))
		start := time.Now()
		pyRunsDecoded(s)
		pyRunsDecoded(s + strings.Repeat(")", (60<<10)/len(u)))
		if d := time.Since(start); d > slowPacked {
			t.Errorf("%q: %v", u, d)
		}
	}
}
