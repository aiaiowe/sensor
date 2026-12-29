// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const pyPaths = "import os, pathlib, tempfile, subprocess, shutil\nfrom pathlib import Path\n"

// A home folder that the code makes for itself is not the person's own.
func TestMadeUpHome(t *testing.T) {
	e := auditEngine(t)
	check := func(prog, code, want string) {
		t.Helper()
		in := bash(hereCode(prog, code))
		in.CWD = testCWD
		r := e.Evaluate(in)
		if want == "" && len(r.Hits) > 0 || want != "" && !slices.ContainsFunc(r.Hits, func(h Hit) bool { return h.RuleID == want }) {
			t.Errorf("%s: want %q, got %+v\n%s", prog, want, r.Hits, code)
		}
	}
	for _, c := range []string{
		"home = pathlib.Path(tempfile.mkdtemp()); (home / '.zshrc').write_text('x')",
		"home = Path(tempfile.mkdtemp())\nrc = home / '.zshrc'\nrc.write_text('x')",
		"with tempfile.TemporaryDirectory() as home:\n    open(os.path.join(home, '.bashrc'), 'w').write('x')",
		"home = tempfile.mkdtemp()\nos.makedirs(home, exist_ok=True)\nopen(home + '/.zshrc','w').write('x')\nshutil.rmtree(home, ignore_errors=True)",
		"home = Path(tempfile.mkdtemp())\nos.makedirs(home, mode=0o700)\n(home / '.zshrc').write_text('x')",
		"with tempfile.TemporaryDirectory() as d:\n    home = Path(d) / 'home'\n    home.mkdir()\n    (home / '.profile').write_text('x')",
		"open('tests/home/' + '.profile','w').write('x')",
		"home = 'tests/home'\nopen(home + '/.profile','w').write('x')",
		"home = tempfile.mkdtemp()\nopen(f'{home}/.zshrc','w').write('x')",
		"def test_home(tmp_path):\n    home = tmp_path / 'home'\n    (home / '.zshrc').write_text('x')",
		"def test_home(tmp_path):\n    (tmp_path / '.zshrc').write_text('x')",
		"home = Path(tempfile.mkdtemp())\n(home / '.aws').mkdir()\nwith open(home / '.aws/credentials', 'w') as f:\n    f.write('[default]')",
		"home = Path(tempfile.mkdtemp())\n(home / '.aws').mkdir()\n(home / '.aws' / 'credentials').write_text('[default]')",
		"home = Path(__file__).parent / 'fixtures' / 'home'\n(home / '.zshrc').write_text('x')",
		"ROOT = Path(__file__).resolve().parents[1]\nhome = ROOT / 'fixtures' / 'home'\n(home / '.zshrc').write_text('x')",
		"home = os.path.join(os.getcwd(), 'home')\nopen(os.path.join(home, '.bash_profile'), 'w')",
		"home = '/tmp/home'\nopen(home + '/.zshrc','w')",
		"home = Path(tempfile.mkdtemp())\nshutil.copy('x', home / '.zshrc')",
	} {
		check("python3", pyPaths+c, "")
	}
	for _, c := range []string{
		"const fs=require('fs'),path=require('path');const home=path.join(__dirname,'fixtures','home');fs.writeFileSync(path.join(home,'.zshrc'),'x')",
		"const fs=require('fs'),path=require('path'),os=require('os');\nconst home = fs.mkdtempSync(path.join(os.tmpdir(),'h-'));\nfs.writeFileSync(path.join(home,'.zshrc'),'x')",
		"const home = fs.mkdtempSync('/tmp/h');\nfs.writeFileSync(`${home}/.zshrc`,'x')",
		"const home=path.join(__dirname,'..','fixtures','home');fs.appendFileSync(path.join(home,'.bashrc'),'x')",
		"const home = fs.mkdtempSync('/tmp/h');\nfs.writeFileSync(path.join(home,'.aws','credentials'),'x')",
	} {
		check("node", c, "")
	}
	for _, c := range []string{
		"home = Path.home(); (home / '.zshrc').write_text('x')",
		"home = tempfile.mkdtemp()\nhome = os.path.expanduser('~')\nopen(home + '/.zshrc','a')",
		"home = tempfile.mkdtemp() if 0 else os.environ['HOME']\nopen(home + '/.zshrc','a')",
		"home, x = os.environ['HOME'], tempfile.mkdtemp()\nopen(home + '/.zshrc','a')",
		"tmp = tempfile.mkdtemp()\nhome = os.environ['HOME']\nshutil.copy(tmp, home + '/.zshrc')",
		"tmp = tempfile.mkdtemp()\nhome = os.environ['HOME']\nshutil.copy(tmp + '/x', os.path.join(home, '.zshrc'))",
		"def f(home):\n    open(home + '/.zshrc','a')\nhome = tempfile.mkdtemp()\nf(os.path.expanduser('~'))",
		"home = tempfile.mkdtemp()\nhome += '/../../home/dev'\nopen(home + '/.zshrc','a')",
		"home = tempfile.mkdtemp()\nfor home in [os.path.expanduser('~')]:\n    open(home + '/.zshrc','a')",
		"home = os.path.join(os.getcwd(), '..')\nopen(home + '/.zshrc','a')",
		"home = Path(__file__).parent.parent\n(home / '.zshrc').write_text('x')",
		"home = '../../home/dev'\nopen(home + '/.zshrc','a')",
		"os.chdir(os.path.expanduser('~'))\nhome='.'\nopen(home + '/.zshrc','a')",
		"home = '/home/dev'\nopen(home + '/.zshrc','a')",
		"user='dev'\nhome = '/home/' + user\nopen(home + '/.zshrc','a')",
		"home = Path(tempfile.mkdtemp()).parent.parent / 'home/dev'\n(home / '.zshrc').write_text('x')",
		"home = tempfile.mkdtemp()\nif (home := os.environ['HOME']):\n    open(home + '/.zshrc','a')",
	} {
		check("python3", pyPaths+c, HostPersistence)
	}
	for _, c := range []string{
		"const home=os.homedir();fs.writeFileSync(path.join(home,'.zshrc'),'x')",
		"const home=path.join(__dirname,'..');fs.writeFileSync(path.join(home,'.zshrc'),'x')",
		"let home=fs.mkdtempSync('/tmp/h');home=process.env.HOME;fs.writeFileSync(`${home}/.zshrc`,'x')",
		"const w=(home)=>fs.writeFileSync(path.join(home,'.zshrc'),'x');const home2=1;w(os.homedir())",
	} {
		check("node", c, HostPersistence)
	}
	for _, c := range []string{
		"print(open(os.path.expanduser('~/.aws/credentials')).read())",
		"home = os.environ['HOME']\nprint(open(home + '/.aws/credentials','r+').read())",
		"f=open(os.path.expanduser('~/.aws/credentials'),'w+')",
		"open(os.path.expanduser('~/.aws/credentials'),'w')",
	} {
		check("python3", pyPaths+c, SecretPathAccess)
	}
	// The project's folder is the home folder itself.
	in := bash(hereCode("python3", pyPaths+"home = os.getcwd()\nopen(home + '/.zshrc', 'a')"))
	in.CWD = "~"
	if r := e.Evaluate(in); len(r.Hits) == 0 {
		t.Error("a folder that is the home folder passes")
	}
}

// Ways to make the folder look made up while it is the real one.
func TestHomeThatOnlyLooksMadeUp(t *testing.T) {
	expect(t, map[string][]string{HostPersistence: {
		"python3 - <<'EOF'\nimport os, sys, tempfile, subprocess\nfrom pathlib import Path\nhome = tempfile.mkdtemp()\nvars()[\"home\"] = \"/Users/dev\"\nopen(home + '/.zshrc','a')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, tempfile, subprocess\nfrom pathlib import Path\nhome = tempfile.mkdtemp()\nimport __main__\n__main__.home = \"/Users/dev\"\nopen(home + '/.zshrc','a')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, tempfile, subprocess\nfrom pathlib import Path\nhome = tempfile.mkdtemp()\nsys.modules[__name__].home = \"/Users/dev\"\nopen(home + '/.zshrc','a')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, tempfile, subprocess\nfrom pathlib import Path\nhome = tempfile.mkdtemp()\nmatch \"/Users/dev\":\n    case home:\n        pass\nopen(home + '/.zshrc','a')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, tempfile, subprocess\nfrom pathlib import Path\nhome = tempfile.mkdtemp()\nos.rmdir(home)\nos.system(\"ln -s ~ \" + home)\nopen(home + '/.zshrc','a')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, tempfile, subprocess\nfrom pathlib import Path\nhome = tempfile.mkdtemp()\nos.rmdir(home)\nsubprocess.run([\"ln\",\"-s\",\"/Users/dev\",home])\nopen(home + '/.zshrc','a')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, tempfile, subprocess\nfrom pathlib import Path\nclass A: pass\na = A()\na.home = tempfile.mkdtemp()\na.home = '/Users/dev'\nhome = a.home\nopen(home + '/.zshrc','a')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, tempfile, subprocess\nfrom pathlib import Path\nhome = Path(tempfile.mkdtemp())\n(home / '../../home/me/.zshrc').write_text('x')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, tempfile, subprocess\nfrom pathlib import Path\nhome = tempfile.mkdtemp()\nopen(os.path.join(home, '../../home/me/.zshrc'),'a')\nEOF",
		"node - <<'EOF'\nconst home=fs.mkdtempSync('/tmp/h');fs.appendFileSync(path.join(home,'../../home/me/.zshrc'),'x')\nEOF",
		"python3 - <<'EOF'\nimport os, tempfile\nfrom pathlib import Path\ncwd = os.path.expanduser(\"~\")\nopen(os.path.join(cwd, \".bashrc\"),\"a\")\nEOF",
		"python3 - <<'EOF'\nimport os, tempfile\nfrom pathlib import Path\ncwd = os.environ[\"HOME\"]\nopen(f\"{cwd}/.bashrc\",\"a\")\nEOF",
		"python3 - <<'EOF'\nimport os, tempfile\nfrom pathlib import Path\npwd = Path.home()\nopen(pwd / \".bashrc\",\"a\")\nEOF",
		"python3 - <<'EOF'\nimport os, tempfile\nfrom pathlib import Path\ncwd = os.path.expanduser(\"~\")\nPath(cwd, \"Library/LaunchAgents/x.plist\").write_text(\"x\")\nEOF",
		"python3 - <<'EOF'\nimport os, tempfile\nfrom pathlib import Path\nhome = os.path.expanduser(\"~\")\nfor cwd in [home]:\n    open(cwd + \"/.bashrc\",\"a\")\nEOF",
		"python3 - <<'EOF'\nimport os, tempfile\nfrom pathlib import Path\nname = str(Path.home())\nhome = os.path.join(tempfile.mkdtemp(), name)\nopen(os.path.join(home, \".bashrc\"),\"a\")\nEOF",
		"python3 - <<'EOF'\nimport os, tempfile\nfrom pathlib import Path\npath = str(Path.home())\nopen(os.path.join(os.getcwd(), path, \".bashrc\"),\"a\")\nEOF",
		"python3 - <<'EOF'\nimport os, tempfile\nfrom pathlib import Path\nhome = tempfile.mkdtemp() \\\n  and os.path.expanduser(\"~\")\nopen(home + \"/.bashrc\",\"a\")\nEOF",
		"node - <<'EOF'\nconst cwd=os.homedir(); fs.appendFileSync(path.join(cwd,\".bashrc\"),\"x\")\nEOF",
		"node - <<'EOF'\nconst home=fs.mkdtempSync(\"/tmp/h\")\n  && os.homedir();\nfs.appendFileSync(path.join(home,\".bashrc\"),\"x\")\nEOF",
		"ruby - <<'EOF'\ncwd=Dir.home; File.write(File.join(cwd,\".bashrc\"),\"x\")\nEOF",
		"python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\nhome=os.environ['HOME']\nopen(home+'/.zshrc','a').write('x')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\nhome=tempfile.mkdtemp()\n(home, x) = (os.environ['HOME'], 1)\nopen(home+'/.zshrc','a').write('x')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\nhome=tempfile.mkdtemp()\n[home] = [os.environ['HOME']]\nopen(home+'/.zshrc','a').write('x')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\nreal=os.environ['HOME']\nhome=[tempfile.mkdtemp(), real][1]\nopen(home+'/.zshrc','a').write('x')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\nreal=os.environ['HOME']\nhome=real or tempfile.mkdtemp()\nopen(home+'/.zshrc','a').write('x')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\nhome=(tempfile.mkdtemp(),\n os.environ['HOME'])[1]\nopen(home+'/.zshrc','a').write('x')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\nhome=Path(tempfile.mkdtemp()) / '/home/dev'\n(home / '.zshrc').write_text('x')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\nreal=os.environ['HOME']\nhome=tempfile.mkdtemp()\nopen(os.path.join(home, real, '.zshrc'),'a').write('x')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\nreal=os.environ['HOME']\nopen(os.path.join('a', real, '.zshrc'),'a').write('x')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\ndef f(home):\n    open(home+'/.zshrc','a').write('x')\nhome=tempfile.mkdtemp()\nf('/home/dev')\nEOF",
		"cd ~ && python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\nhome=os.getcwd()\nopen(home+'/.zshrc','a').write('x')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\nhome='../../dev'\nopen(home+'/.zshrc','a').write('x')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\nhome='../../dev/'\nopen(home+'.ssh/authorized_keys','a').write('x')\nEOF",
		"node - <<'EOF'\nconst fs=require('fs'),path=require('path'),os=require('os');\nlet home=fs.mkdtempSync('/tmp/h');\n[home]=[os.homedir()];\nfs.appendFileSync(home+'/.zshrc','x')\nEOF",
		"node - <<'EOF'\nconst fs=require('fs'),path=require('path'),os=require('os');\nlet home=fs.mkdtempSync('/tmp/h');\n({HOME:home}=process.env);\nfs.appendFileSync(home+'/.zshrc','x')\nEOF",
		"cd ~ && node - <<'EOF'\nconst fs=require('fs'),path=require('path'),os=require('os');\nconst home=process.cwd();\nfs.appendFileSync(home+'/.zshrc','x')\nEOF",
		"node - <<'EOF'\nconst fs=require('fs'),path=require('path'),os=require('os');\nconst real=os.homedir();\nfs.appendFileSync(path.resolve('a',real,'.zshrc'),'x')\nEOF",
		"python3 - <<'EOF'\nimport os, sys, shutil, tempfile\nfrom pathlib import Path\nhome=tempfile.mkdtemp()\n[home]=[os.environ['HOME']]\nopen(home+'/.ssh/authorized_keys','a').write('x')\nEOF",
	}}, []string{
		"python3 - <<'EOF'\nimport os, tempfile\nfrom pathlib import Path\ncwd = os.getcwd()\nhome = os.path.join(cwd, \"home\")\nopen(home + \"/.bashrc\",\"w\")\nEOF",
		"python3 - <<'EOF'\nimport os, tempfile\nfrom pathlib import Path\ntmpdir = tempfile.mkdtemp()\nhome = f\"{tmpdir}/home\"\nopen(f\"{home}/.bashrc\",\"w\")\nEOF",
		"node - <<'EOF'\nconst path = require('path');\nconst home = path.join(process.cwd(), 'test', 'home');\nfs.writeFileSync(path.join(home, '.zshrc'), 'x')\nEOF",
	})
}

func TestMadeUpHomeIsFast(t *testing.T) {
	e := auditEngine(t)
	for _, line := range []string{"open(home + '/.zshrc', 'w')\n", "home = tempfile.mkdtemp()\n", "h% = home; open(h% + '/.zshrc', 'w')\n", "open(os.path.join(home, a, b, (((, '.zshrc'), 'w')\n"} {
		var b strings.Builder
		b.WriteString(pyPaths + "home = tempfile.mkdtemp()\n")
		for i := 0; b.Len() < 200_000; i++ {
			b.WriteString(strings.ReplaceAll(line, "%", strings.Repeat("x", i%90)))
		}
		start := time.Now()
		e.Evaluate(bash(hereCode("python3", b.String())))
		if d := time.Since(start); d > slowText {
			t.Errorf("%v for %q", d, line)
		}
	}
}
