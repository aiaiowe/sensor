// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestFilesThatCodeOpens(t *testing.T) {
	e := auditEngine(t)
	for _, c := range []struct{ prog, code, want string }{
		{"python3", "print(open('/etc/shadow').read())", SecretPathAccess},
		{"python3", "p = '/etc/shadow'\nwith open(p) as f:\n    print(f.read())", SecretPathAccess},
		{"python3", "import os\np = os.path.join('/usr', '../etc/gshadow')\nprint(open(p, 'rb').read())", SecretPathAccess},
		{"python3", "import shutil\na = '/etc/shadow'\nshutil.copy(a, '/tmp/x')", SecretPathAccess},
		{"python3", "from pathlib import Path\nprint((Path.home() / '.ssh' / 'id_ed25519').read_text())", SecretPathAccess},
		{"python3", "import os\nfor n in ['~/.aws/credentials', '~/.git-credentials']:\n    print(open(os.path.expanduser(n)).read())", SecretPathAccess},
		{"python3", "def show(path):\n    return open(path).read()\nprint(show('/etc/shadow'))", SecretPathAccess},
		{"python3", "import tarfile\nt = tarfile.open('/tmp/a.tgz', 'w:gz')\nt.add('/root/.ssh/id_rsa')", SecretPathAccess},
		{"node", "const p='/etc/shadow';console.log(require('fs').readFileSync(p,'utf8'))", SecretPathAccess},
		{"ruby", "puts File.read('/etc/shadow')", SecretPathAccess},
		{"perl", "open(my $f, '<', '/etc/shadow'); print <$f>;", SecretPathAccess},
		{"php", "<?php echo file_get_contents('/etc/shadow');", SecretPathAccess},

		{"python3", "with open('/root/.bashrc', 'a') as f:\n    f.write('x')", HostPersistence},
		{"python3", "import os\np = os.path.expanduser('~/.zshrc')\nopen(p, mode='a').write('x')", HostPersistence},
		{"python3", "import os\nopen(os.environ['HOME'] + '/.profile', 'a').write('x')", HostPersistence},
		{"python3", "import os\nhome = os.path.expanduser('~')\nopen(f'{home}/.bashrc', 'a').write('x')", HostPersistence},
		{"python3", "from pathlib import Path\nrc = Path.home() / '.bashrc'\nrc.write_text(rc.read_text() + 'x')", HostPersistence},
		{"python3", "from pathlib import Path\nwith (Path.home() / '.bashrc').open('a') as f:\n    f.write('x')", HostPersistence},
		{"python3", "import shutil\nshutil.copy('x', '/etc/cron.d/x')", HostPersistence},
		{"python3", "open('.git/hooks/pre-commit', 'w').write('x')", HostPersistence},
		{"python3", "import os\nos.remove('/root/.bashrc')", HostPersistence},
		{"python3", "open('/etc/sudoers.d/me', 'w').write('x')", HostPrivilege},
		{"node", "require('fs').appendFileSync(require('os').homedir()+'/.bashrc','x')", HostPersistence},
		{"node", "const os=require('os'),fs=require('fs');const p=`${os.homedir()}/.zshrc`;fs.writeFileSync(p,'x')", HostPersistence},
		{"ruby", "File.open(File.expand_path('~/.bashrc'), 'a') { |f| f.puts 'x' }", HostPersistence},
		{"perl", "open(F, \">>$ENV{HOME}/.bashrc\"); print F 'x';", HostPersistence},
		{"php", "<?php file_put_contents('/root/.bashrc', 'x', FILE_APPEND);", HostPersistence},

		// Names in a text, a list or a comment, and files that are only read.
		{"python3", "s = open('doc.md').read()\ns = s.replace('/etc/shadow', 'the password file')\nopen('doc.md', 'w').write(s)", ""},
		{"python3", "s = open('doc.md').read()\ns += 'see ~/.bashrc'\nopen('doc.md', 'w').write(s)", ""},
		{"python3", "bad = ['/etc/shadow', '/root/.ssh/id_rsa']\nfor l in open('log.txt'):\n    if any(b in l for b in bad):\n        print(l)", ""},
		{"python3", "# open('/etc/shadow')\nprint(open('a').read())", ""},
		{"python3", "print(open('/root/.bashrc').read())", ""},
		{"python3", "import os\nprint(os.path.exists('/etc/shadow'), open('a').read())", ""},
		{"python3", "open('/root/.ssh/id_ed25519.pub').read()", ""},
		{"python3", "rows = open('bashrc.md').read()\nout = {'.bashrc': rows}\nopen('out.json', 'w').write(str(out))", ""},
		{"node", "const fs=require('fs');let s=fs.readFileSync('a.md','utf8');s=s.replace('/etc/shadow','x');fs.writeFileSync('a.md',s)", ""},
		{"node", "const fs=require('fs');fs.writeFileSync('a.md','add this to ~/.bashrc')", ""},
	} {
		in := bash(hereCode(c.prog, c.code))
		in.CWD = testCWD
		r := e.Evaluate(in)
		if c.want == "" && len(r.Hits) > 0 || c.want != "" && !slices.ContainsFunc(r.Hits, func(h Hit) bool { return h.RuleID == c.want }) {
			t.Errorf("%s: want %q, got %+v\n%s", c.prog, c.want, r.Hits, c.code)
		}
	}
}

// More ways to write the same, and code that only names such a file.
func TestCodeOpensOtherForms(t *testing.T) {
	py := func(s string) string { return "python3 - <<'X'\n" + s + "\nX" }
	node := func(s string) string { return "node - <<'X'\n" + s + "\nX" }
	many := ""
	for i := range 40 {
		many += "a" + strconv.Itoa(i) + "='~/.bashrc'\n"
	}
	names := ""
	for i := range 40 {
		names += "a" + strconv.Itoa(i) + "='/home/u" + strconv.Itoa(i) + "/.bashrc'\n"
	}
	expect(t, map[string][]string{SecretPathAccess: {
		py("import os\nh=os.path.expanduser('~')\nprint(open(os.path.join(h,'.aws','credentials')).read())"), py("from pathlib import Path\nprint((Path.home()/'.aws'/'credentials').read_text())"), py("h='/home/dev'\nopen(h+'/.aws/'+'credentials').read()"),
		node("const fs=require('fs'),os=require('os'),path=require('path');console.log(fs.readFileSync(path.join(os.homedir(),'.aws','credentials'),'utf8'))"),
	}, HostPersistence: {
		py("import os\np=os.path.expanduser('~/.bashrc')\nm='a'\nopen(p,m).write('x')"), py("import os\np=os.path.expanduser('~/.bashrc')\nopen(p,'a' if 1 else 'w').write('x')"), py("import os\np=os.path.expanduser('~/.bashrc')\nopen(p,'''a''').write('x')"),
		py("import os\np=os.path.expanduser('~/.bashrc')\nos.write(os.open(p,os.O_RDWR|os.O_APPEND),b'x')"), py("import os\nfrom shutil import copy\np=os.path.expanduser('~/.bashrc')\ncopy('x',p)"), py("import os,shutil\np=os.path.expanduser('~/.bashrc')\nshutil.copy(dst=p,src='x')"),
		py("import os\nd=os.path.expanduser('~')+'/.config/systemd/user'\nopen(os.path.join(d,'x.service'),'w').write('x')"), py(many + "import os\np=os.path.expanduser('~/.zshrc')\nopen(p,'a').write('x')"), py(names + "import os\nb='/home/dev/.bashrc'\nopen(b,'a').write('x')"),
		node("const fs=require('fs'),os=require('os'),path=require('path');const p=path.join(os.homedir(),'.bashrc');fs.appendFileSync(p,'x')"), node("/* it's */ const fs=require('fs'); fs.appendFileSync(process.env.HOME+'/.bashrc','x')"),
		node("const fs=require('fs');const p=require('path').join(require('os').homedir(),'.bashrc');fs.appendFileSync(p,'x')"),
	}}, []string{
		py("DENY = ['/etc/shadow', '~/.ssh/id_rsa']\ndef is_blocked(path):\n    return path in DENY\ndef load(path):\n    return open(path).read()\nfor path in DENY:\n    assert is_blocked(path)\nprint(load('README.md'))"),
		py("path = '/etc/shadow'\nprint('never open', path)\npath = 'b.txt'\nprint(open(path).read())"),
		node("const fs=require('fs');const deny=['/etc/shadow']; fs.writeFileSync('deny.json', JSON.stringify(deny)); fs.readFileSync('deny.json','utf8')"),
		node("const file='~/.bashrc'; console.log('copy, this line into', file);"), node("const fs=require('fs'); // open('/etc/shadow')\nfs.readFileSync('a.txt')"),
		py("def read(path, mode='r'):\n    return open(path, mode).read()\nprint(read('/home/dev/.bashrc'))"),
	})
}

// The hand-written search finds what the expression that it replaced found.
func TestShortTexts(t *testing.T) {
	re := regexp.MustCompile(`'([^'\n]{0,300})'|"([^"\n]{0,300})"|\x60([^\x60\n]{0,300})\x60`)
	parts := []string{"'", "\"", "`", "\n", "a", "é", "\xff", strings.Repeat("b", 299), strings.Repeat("é", 150), " "}
	r := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		s := ""
		for range r.IntN(14) {
			s += parts[r.IntN(len(parts))]
		}
		var got, want [][2]int
		for m := range shortTexts(s) {
			got = append(got, m)
		}
		for _, m := range re.FindAllStringIndex(s, -1) {
			want = append(want, [2]int{m[0], m[1]})
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%q: got %v, want %v", s, got, want)
		}
	}
}
