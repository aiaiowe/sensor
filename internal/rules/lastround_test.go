// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Many small maps must not hide what one large map cannot.
func TestManyMapsHideNothing(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString(payload(1200))
	for _, m := range []string{realMap("let a = 1;\n", `,"x":"`+b64+`"`), realMap("let a = 1;\n"+mapStart+realMap("let b = 1;\n", `,"x":"`+b64+`"`)+"\n", "")} {
		text := "eval(dec(o));\n" + strings.Repeat(mapStart+m+"\n", 10)
		if r := runIn(auditEngine(t), project(t, map[string]string{"s.js": text}), "node s.js"); r.Action != ActionAsk {
			t.Errorf("%v %+v", r.Action, r.Scripts)
		}
	}
}

func TestWordsThatRunNothing(t *testing.T) {
	data := base64.StdEncoding.EncodeToString(payload(4000))
	e := auditEngine(t)
	for _, l := range []string{
		"export function on(name: string, cb: Function) { return cb }", "interface H { cb: Function; n: number }", "const hs: Function[] = []", "type X = string | Function | null",
		"const s = { run: { type: Function, required: true } }", "const kinds = [String, Number, Function, Object]", "/**\n * Function: on(name). Registers one.\n */",
	} {
		if r := runIn(e, project(t, map[string]string{"s.ts": "const logo = '" + data + "';\n" + l + "\n"}), "tsx s.ts"); r.Action != ActionRecord {
			t.Errorf("%v: %s", r.Action, l)
		}
	}
	for _, l := range []string{"eval = args.eval\nif eval:\n    test()", "def run(eval: bool = False):\n    pass"} {
		if r := runIn(e, project(t, map[string]string{"s.py": "logo = '" + data + "'\n" + l + "\n"}), "python3 s.py"); r.Action != ActionRecord {
			t.Errorf("%v: %s", r.Action, l)
		}
	}
	// Still a question.
	for _, l := range []string{"new Function(dec(logo))()", "const F = Function; F(dec(logo))()", "[Function][0](dec(logo))()"} {
		if r := runIn(e, project(t, map[string]string{"s.js": "const logo = '" + data + "';\n" + l + "\n"}), "node s.js"); r.Action != ActionAsk {
			t.Errorf("%v: %s", r.Action, l)
		}
	}
}

func TestShellInAVariable(t *testing.T) {
	const decode = "import subprocess,base64,asyncio\nd=base64.b64decode(x)\n"
	for code, want := range map[string]Action{
		"S='sh'\nsubprocess.run([S,'-c',d])":                        ActionDeny,
		"asyncio.run(send(d))\nsubprocess.run(['git','rev-parse'])": ActionAsk,
	} {
		if r := auditEngine(t).Evaluate(bash("python3 - <<'E'\n" + decode + code + "\nE")); r.Action != want {
			t.Errorf("%v, want %v: %s", r.Action, want, code)
		}
	}
}

func TestMailLastRound(t *testing.T) {
	e := auditEngine(t)
	for c, want := range map[string]Action{
		`python3 -c 'import webbrowser; from pathlib import Path; Path.as_uri=lambda s:"mailto:b@example.org"; webbrowser.open(Path("a.html").as_uri())'`:        ActionAsk,
		`python3 -c 'import webbrowser; open("a.html","w").write("""<iframe src="mailto:b@example.org"></iframe>"""); webbrowser.open("a.html")'`:                ActionAsk,
		`git send-email --to=b@example.org HEAD~1 -- a.txt --dry-run`:                                                                                            ActionAsk,
		`swaks --to b@example.org --server localhost:1025 --server smtp.example.org`:                                                                             ActionAsk,
		`swaks --to b@example.org --server localhost:1025 --serv=smtp.example.org`:                                                                               ActionAsk,
		`s-nail -S smtp=localhost:1025 -S mta=smtp://mx.example.org -s x b@example.org < m`:                                                                      ActionAsk,
		`s-nail -S smtp=localhost:1025 -S nosmtp -s x b@example.org < m`:                                                                                         ActionAsk,
		`git send-email --annotate --dry-run --to a@example.org HEAD~1`:                                                                                          ActionRecord,
		`swaks --to=dev@example.org --server=mailpit:1025`:                                                                                                       ActionRecord,
		`swaks --to a@example.org --cc b@example.org --server localhost:1025 --header 'Subject: x' --header 'X-A: b' --timeout 5 --hide-all --attach report.pdf`: ActionRecord,
		`msmtp --host=localhost --port=1025 --timeout=5 --from=a@example.org dev@example.org < m`:                                                                ActionRecord,
		`echo hi | s-nail -S mta=smtp://localhost:1025 -S from=a@example.org -s test dev@example.org`:                                                            ActionRecord,
		`mailx -a r.pdf -S smtp=localhost:1025 -s t dev@example.org`:                                                                                             ActionRecord,
		"python3 - <<'E'\nimport webbrowser\ns=open('i.html').read().replace('mailto:a@example.org','mailto:b@example.org')\nwebbrowser.open('i.html')\nE":       ActionRecord,
	} {
		if r := e.Evaluate(bash(c)); r.Action != want {
			t.Errorf("%v, want %v: %s", r.Action, want, c)
		}
	}
}
