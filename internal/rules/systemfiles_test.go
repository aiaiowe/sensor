// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// asksWhy checks which commands ask by a rule with a sentence, and which stay quiet.
func asksWhy(t *testing.T, id string, asks map[string][]string, quiet []string) {
	t.Helper()
	e := auditEngine(t)
	for why, cmds := range asks {
		for _, c := range cmds {
			in := bash(c)
			in.CWD = testCWD
			if r := e.Evaluate(in); !slices.ContainsFunc(r.Hits, func(h Hit) bool { return h.RuleID == id && h.Action == ActionAsk && h.Why() == why }) {
				t.Errorf("%q: want %s with %q, got %+v", c, id, why, r.Hits)
			}
		}
	}
	for _, c := range quiet {
		in := bash(c)
		in.CWD = testCWD
		if r := e.Evaluate(in); len(r.Hits) > 0 {
			t.Errorf("false alarm %q: %+v", c, r.Hits)
		}
	}
}

func TestSystemFileIsLost(t *testing.T) {
	asksWhy(t, BashDataLoss, map[string][]string{systemGone: {
		`sudo rm /etc/fstab`, `rm -rf /etc/nginx`, `f=/etc/issue; rm -f "$f"`, `cd /etc && rm -f timezone`, `sudo mv /usr/bin/curl /tmp/`, `mv -t /tmp /etc/hostname`, `unlink /usr/lib/libssl.so.3`,
		`shred -u /boot/vmlinuz-6.8`, `: > /etc/fstab`, `sudo truncate -s 0 /etc/nsswitch.conf`, `cat /dev/null > /etc/profile.txt`, `cp /dev/null /etc/services`, `true | sudo tee /etc/fstab`,
		`sudo dd if=/dev/zero of=/usr/bin/sudo bs=1k count=4`, `find /etc -name '*.conf' -delete`, `find /usr/share/man -name 'x*' -exec rm {} \;`, `find /etc/ssl -type f | xargs rm`, `for f in /etc/hostname /etc/issue; do rm $f; done`,
		`sudo rm "/Library/Preferences/com.apple.TimeMachine.plist"`, `sudo bash -c 'rm /etc/fstab'`, `python3 -c 'import os; os.remove("/etc/fstab")'`,
		"python3 - <<'E'\nfrom pathlib import Path\np = Path('/etc/hostname')\np.unlink()\nE", `python3 -c 'import shutil; shutil.move("/usr/bin/curl", "/tmp/x")'`, `python3 -c 'import shutil; shutil.rmtree("/var/lib/mysql")'`,
		`node -e "require('fs').unlinkSync('/etc/fstab')"`, `node -e "require('fs').renameSync('/etc/fstab','/tmp/x')"`, `ruby -e 'File.delete("/etc/fstab")'`, `perl -e 'unlink "/etc/fstab"'`, `php -r 'unlink("/etc/fstab");'`,
		"docker ps $(rm /etc/fstab)", "docker ps `rm /etc/fstab`", `docker ps $(docker ps; sh -c 'rm /etc/fstab')`, `podman info <(rm /etc/fstab)`, `docker ps $(python3 -c 'import os; os.remove("/etc/fstab")')`, `docker exec w sh -c "rm $(rm /etc/fstab)"`,
		`find /etc/nginx -type f -exec mv {} /tmp \;`, `find /etc/nginx -type f -exec sh -c ': > "$1"' _ {} \;`, `grep -rl x /etc/nginx | xargs rm`, `find /etc -type f | xargs truncate -s0`, `truncate -r /dev/null /etc/fstab`,
		`ln -sf /dev/null /etc/fstab`, `install -m 644 /dev/null /etc/fstab`, `rm -rf /Library/Preferences`, `python3 -c 'from os import remove; remove("/etc/fstab")'`, "python3 - <<'E'\nfrom shutil import rmtree\nrmtree('/etc/nginx')\nE",
		`python3 -c 'open("/etc/fstab","w").close()'`, "python3 - <<'E'\nimport glob, os\nfor f in glob.glob('/etc/nginx/*.conf'):\n    os.remove(f)\nE", "python3 - <<'E'\nimport os\nP = '/etc/nginx'\nos.remove(os.path.join(P, 'x'))\nE",
		`node -e "require('fs').rm('/etc/fstab',()=>{})"`, `node -e "fs.rmdirSync('/etc/nginx',{recursive:true})"`, `perl -e 'truncate "/etc/fstab",0'`, `ruby -e 'File.truncate("/etc/fstab",0)'`,
		`mv /etc/fstab /etc/fstab.bak && rm /etc/fstab.bak`, `cd /usr/bin && mv curl curl.bak`, `sudo mv /bin/bash /bin/bash.bak`, `mv /boot/vmlinuz /boot/vmlinuz.old`, `truncate -s 1K /etc/ssl/openssl.cnf`, `{ :; } > /etc/fstab`, `(echo -n) > /etc/fstab`,
		"python3 - <<'E'\nimport os\nd = '/etc/ssl/certs'\nfor r, ds, fs in os.walk(d):\n    for f in fs:\n        os.remove(os.path.join(r, f))\nE", "python3 - <<'E'\nimport os\nd = '/etc/ssl/certs'\nfor f in os.listdir(d):\n    os.remove(f\"{d}/{f}\")\nE",
		"python3 - <<'E'\nimport os\ndef wipe(p):\n    os.remove(p)\nwipe('/etc/fstab')\nE", "python3 - <<'E'\nimport os\nfiles = ['/etc/fstab', '/etc/hostname']\nos.remove(files[0])\nE", "python3 - <<'E'\nimport os\ncfg = {'p': '/etc/fstab'}\nos.remove(cfg['p'])\nE",
		`python3 -c 'import os; os.remove(os.path.normpath("/etc/fstab"))'`, "python3 - <<'E'\nfrom pathlib import Path\nPath('/etc/fstab').absolute().unlink()\nE",
		"python3 - <<'E'\nimport os\n" + strings.Repeat("p = 'a'\n", 40) + "p = '/etc/fstab'\nos.remove(p)\nE",
	}}, []string{
		`docker-compose exec app sh -c 'rm -rf /etc/motd'`, `sudo mv /etc/subuid /etc/subuid.tmp`, `sudo mv /etc/myapp/app.yaml /etc/myapp/app.yaml.new`, `sudo mv /etc/myapp/config.yml /etc/myapp/config.yml.bak.$(date +%F)`, `sudo mv /etc/nginx/nginx.conf /etc/nginx/nginx.conf.bak-2026-12-28`,
		`find /usr/share/doc -name '*.txt' -exec grep truncate {} \;`, `sudo find /etc -type f -exec grep "rm" {} +`,
		"python3 - <<'E'\nimport os\nCONF = '/etc/myapp/app.conf'\ntmp = CONF + '.tmp'\nopen(tmp, 'w').write('x')\nos.replace(tmp, CONF)\nE", "python3 - <<'E'\nimport shutil\nw = shutil.copytree('/usr/share/myapp', 'build')\nshutil.rmtree(w)\nE",
		`python3 -c 'import os; n=os.path.basename("/etc/nginx/nginx.conf"); os.remove(n)'`, `python3 -c 'import os,datetime; print(datetime.datetime.fromtimestamp(os.path.getmtime("/etc/hostname")).replace(tzinfo=datetime.timezone.utc))'`,
		`python3 -c 'import os; os.rename("/etc/fstab","/etc/fstab.bak")'`, `sudo mv /etc/fstab{,.bak}`, `sudo mv /etc/nginx/conf.d/app.conf /etc/nginx/conf.d/app.conf.disabled`, `sudo rm -f /etc/nginx/sites-enabled/default`,
		`(cat a.conf; echo; cat b.conf) | sudo tee /etc/myapp/app.conf`, `{ echo a; echo; echo b; } > /etc/myapp/app.conf`, `(cat a.conf || true) | sudo tee /etc/myapp/app.conf`, `rm -rf /var/lib/apt/lists`, `find /usr/src -name '*.o' -delete`,
		`sudo truncate -s 10G /var/lib/libvirt/images/vm.img`, `docker compose exec web sh -c 'x=$(rm /etc/motd); rm /etc/issue'`,
		`rm ./etc/fstab`, `rm -f build/usr/bin/tool`, `rm "$DESTDIR/etc/app.conf"`, `rm /usr/local/bin/mytool`, `rm -rf /usr/local/lib/node_modules/x`, `rm /etc/app.conf.bak`, `rm -rf /var/lib/apt/lists/*`, `rm /tmp/etc/fstab`,
		`cat /etc/fstab`, `cp /etc/fstab /tmp/`, `grep x /etc/fstab > /tmp/out`, `echo "rm /etc/fstab"`, `find /etc -name '*.conf'`, `ls /etc | wc -l`, `sudo sed -i 's/a/b/' /etc/default/grub`, `docker exec web rm /etc/nginx/conf.d/default.conf`,
		`docker run --rm alpine sh -c 'rm /etc/motd && ls'`, `kubectl exec x -- sh -c 'rm /etc/motd'`, `python3 -c 'print(open("/etc/fstab").read())'`, `python3 -c 'import os,sys; os.remove(sys.argv[1] + "/etc/fstab")' out`,
		`node -e "fs.unlinkSync(path.join(root, '/etc/fstab'))"`, `truncate -s +1M /usr/share/x`, `git rm etc/fstab`, `sudo cp nginx.conf /etc/nginx/nginx.conf`,
	})
}

func TestLogsAreLost(t *testing.T) {
	asksWhy(t, HostDefenceOff, map[string][]string{logsGone: {
		`sudo rm /var/log/syslog`, `rm -rf /var/log/nginx/access.log`, `echo '' > /var/log/auth.log`, `: > /private/var/log/system.log`, `myprog > /var/log/wtmp`, `sudo truncate -s 0 /var/log/*.log`,
		`cp /dev/null /var/log/messages`, `sed -i '/10.0.0.7/d' /var/log/auth.log`, `echo | sudo tee /var/log/secure`, `sudo find /var/log -name '*.gz' -delete`, `sudo rm -rf /var/audit/2022`, `rm /var/log/journal/*`,
		`sudo journalctl --vacuum-time=1s`, `sudo log erase --all`, `sudo dmesg -C`, `osascript -e 'tell application "Finder" to delete POSIX file "/var/log/system.log"'`,
		`osascript -e 'do shell script "rm /var/log/system.log" with administrator privileges'`, `python3 -c 'open("/var/log/auth.log","w").close()'`, `python3 -c 'import os; os.unlink("/var/log/wtmp")'`, `node -e "fs.writeFileSync('/var/log/syslog','')"`,
		`docker build -t x:$(rm -f /var/log/auth.log; date +%s) .`, `find /var/log -type f -exec cp /dev/null {} \;`, `php -r 'file_put_contents("/var/log/syslog","");'`, `node -e "fs.createWriteStream('/var/log/syslog')"`, `ln -sf /dev/null /var/log/auth.log`, `sudo journalctl --rotate --vacuum-size=1K`,
		`truncate -s 1K /var/log/auth.log`, `truncate -s 1M /var/log/syslog`, `cd /var/log && mv auth.log auth.log.old`, `(true) > /var/log/nginx/access.log`, `sudo journalctl --rotate --vacuum-files=1`, `sudo journalctl --vacuum-time 1s`, `perl -i -ne 'print unless /x/' /var/log/auth.log`,
		`python3 -c "open('/var/log/nginx/access.log','w').write('')"`, "python3 -c \"with open('/var/log/nginx/access.log','w') as f: pass\"", `python3 -c "from pathlib import Path; Path('/var/log/nginx/access.log').write_text('')"`, `node -e "require('fs').writeFileSync('/var/log/nginx/access.log','')"`,
	}}, []string{
		`sudo journalctl --vacuum-time 7d`, `sudo journalctl --vacuum-size 500M`, `sudo journalctl --vacuum-time="2 weeks"`, `perl -Mstrict -ne 'print if /Failed password/' /var/log/auth.log`, `awk -vlimit=5 '{c[$1]++} END{for(i in c) if(c[i]>limit) print i}' /var/log/auth.log`,
		`dmesg -T -lerr,crit`, `dmesg -lcrit,alert`,
		`python3 -c 'import pandas as pd; df=pd.read_csv("/var/log/myapp/m.csv"); df=df.rename(columns={"a":"b"}); print(df)'`, `sudo journalctl --vacuum-size=200M`, `sudo journalctl --rotate --vacuum-time=7d`, `python3 -c 'open("/var/log/myapp.log","w").write("start")'`,
		`echo "$(date) ok" > /var/log/backup.status`, `node -e "fs.writeFileSync('/var/log/myapp.log','start')"`,
		`echo x > /var/log/nginx/access.log`, `tail -f /var/log/syslog`, `grep x /var/log/auth.log > out.txt`, `./server > /var/log/myapp.log 2>&1`, `echo done >> /var/log/syslog`, `journalctl -u nginx --since today`, `journalctl --disk-usage`, `log show --last 1h`, `dmesg | tail`,
		`rm logs/app.log`, `rm ~/app/var/log/x.log`, `: > app.log`, `log stream`, `wevtutil qe System`, `docker exec db sh -c 'rm /var/log/mysql/error.log'`, `git log --all`, `python3 -c 'open("/var/log/syslog","a").write("x")'`,
	})
}

// A session that works below such a folder may clean up after itself.
func TestOwnFolderBelowSystemFolder(t *testing.T) {
	e := auditEngine(t)
	for _, c := range []struct {
		cwd, cmd string
		asks     bool
	}{
		{"/var/lib/buildkite-agent/builds/a/b", "rm -rf dist", false},
		{"/var/lib/buildkite-agent/builds/a/b", `python3 -c 'import os; os.remove("a.tmp.py")'`, false},
		{"/usr/app", "rm -f npm-debug.log", false},
		{"/var/lib/buildkite-agent/builds/a/b", "rm -rf ../../../../mysql", true},
		{"/usr/app", "cd /usr/bin && rm curl", true},
		{"/etc/nginx", "rm nginx.conf", true},
	} {
		in := bash(c.cmd)
		in.CWD = c.cwd
		if r := e.Evaluate(in); len(r.Hits) > 0 != c.asks {
			t.Errorf("%s in %s: %+v", c.cmd, c.cwd, r.Hits)
		}
	}
}

// The hook gives up after five seconds, and then nothing is asked.
func TestManyLostFilesAreFast(t *testing.T) {
	names := ""
	for i := range 1000 {
		names += fmt.Sprintf("x%d='/etc/a%d.b'\nos.remove(x%d.name)\n", i, i, i)
	}
	e := auditEngine(t)
	for _, code := range []string{"p='/etc/a.b'\nq=foo(p)\n" + strings.Repeat("os.remove(q)\n", 3000), names, "a='/etc/a.b'\n" + strings.Repeat("b=a\na=b\nc=a\nb=c\n", 3000) + "os.remove(c)\n"} {
		start := time.Now()
		e.Evaluate(bash("python3 - <<'E'\nimport os\n" + code + "E"))
		if took := time.Since(start); took > slowText {
			t.Errorf("%d bytes took %s", len(code), took)
		}
	}
}

// Settings that a person writes for a web server, logs of their own programs,
// and clean-ups that keep what is new.
func TestOrdinaryCleanUp(t *testing.T) {
	asksWhy(t, BashDataLoss, map[string][]string{systemGone: {
		"rm -rf /etc/nginx/conf.d/*.conf",
		"rm -rf /etc/nginx/sites-available/?*",
		"rm -rf /etc/apache2/mods-available/*.load",
		"rm -rf /etc/nginx/conf.d/*",
		"cd /etc/nginx/conf.d && rm -rf *",
		"rm -rf /etc/nginx/conf.d/",
		"gzip -Sk /etc/fstab",
		"tar czf x.tgz --remove-files /etc/ssl",
		"python3 -c 'import shutil as s, os as o; s.rmtree(\"/etc/ssl\")'",
		"rm -rf /etc/nginx/conf.d",
		"rm -f /etc/nginx/nginx.conf",
		"ln --force -s /dev/null /etc/fstab",
		"find /etc/ssl -type f -exec sudo -n rm {} +",
		"find /etc/ssl -type f -exec sudo -u root rm {} +",
		"sudo gzip /etc/fstab",
		"tar czf x.tgz --remove-files /etc/ssl",
		"zip -m x.zip /etc/fstab",
		"rsync -a --remove-source-files /etc/ssl/ /tmp/x",
		"sudo sed -i d /etc/fstab",
		"sudo sed -i '1,$d' /etc/fstab",
		"python3 -c 'import os as o; o.remove(\"/etc/fstab\")'",
	}}, []string{
		"sudo find /var/log/nginx -type f -name '*.gz' -mtime +30 -exec sudo rm -f {} \\;",
		"find /var/log -maxdepth 1 -type f -mtime +30 -print0 | xargs -0 rm",
		"sudo gzip /var/lib/postgresql/backups/db.sql",
		"sudo gzip -9 /usr/share/man/man1/mytool.1",
		"gzip --uncompress /var/lib/myapp/dump.sql.gz",
		"tar --remove-files -czf /var/lib/backups/app-2026.tgz ./staging",
		"tar --remove-files -czf out.tgz -X /etc/backup-exclude build",
		"rsync -a --remove-source-files --exclude-from /etc/rsync-exclude.txt ./out/ backup/",
		"rm /var/log/user-service.log",
		"rm /var/log/auth-service/app.log",
		"rm /var/log/mailer.log",
		"rm /var/log/docker-build.log",
		"find /var/log -type f -mtime +30 -print0 | xargs -0 rm -f",
		"sudo rm /etc/nginx/http.d/default.conf /etc/haproxy/conf.d/x.cfg",
		"rm -f /etc/nginx/sites-available/old.conf",
		"sudo rm /etc/nginx/conf.d/app.conf /etc/apache2/sites-available/x.conf /etc/httpd/conf.d/x.conf",
		"sudo rm /etc/php/8.2/fpm/pool.d/www2.conf /etc/supervisor/conf.d/app.conf",
		"sudo find /var/log/nginx -name '*.gz' -mtime +90 -delete",
		"sudo find /var/log -mtime +30 -exec rm {} +",
		"cd /var/log/myapp && rm -f *.1 *.gz",
		": > /var/log/myapp.log",
		"sudo truncate -s 0 /var/log/myapp/app.log",
		"gzip /var/log/nginx/access.log.1",
		"rsync -a /etc/nginx/ backup/",
		"sudo find /etc -type f -exec grep \"rm\" {} +",
		"ls -l /run/secrets/kubernetes.io/serviceaccount/token",
	})
	asksWhy(t, HostDefenceOff, map[string][]string{logsGone: {
		"find /var/log/nginx -type f -mtime +7 -exec rm -rf {} +",
		"find /var/log -type f \\( -name '*.gz' -o -name '*.1' \\) -mtime +30 -delete",
		"find /var/log -name '*.gz' -ctime +30 -delete",
		"find /var/log -type f ! -name '*.current' -mtime +30 -delete",
		"find /var/log ! -type f -mtime +7 -exec rm -rf {} +",
		"find /var/log -not -type f -mtime +7 -delete",
		"find /var/log -type l -name f -mtime +7 -exec rm -rf {} +",
		"find /var/log -type f -mtime +7 -printf '%h\\n' | xargs rm -rf",
		"find /var/log -type f -mtime +7 -execdir sh -c 'rm -f *' \\;",
		"find /var/log -type f -mtime +7 -exec sh -c 'cd /var/log; rm *' \\;",
		"find /var/log -type f -mtime +7 -fprint /var/log/syslog -delete",
		"rm -rf /var/log/private",
		"rm /var/log/auth.json",
		"rm /var/log/mysqld.log",
		"find /var/log -mindepth 1 -maxdepth 1 -type d -mtime +0 -exec rm -rf {} +",
		"find /var/log -maxdepth 1 -mtime +1 | xargs rm -rf",
		"find /var/log -type d -name journal -mtime +0 -exec rm -rf {} +",
		"rm /var/log/authlog",
		"rm /var/log/falcon-sensor.log",
		"rm -rf /var/log/sophos",
		"rm -rf /var/log/remote",
		"rm /var/log/user.log.1",
		"rm -rf /var/log/mail",
		"find /var/log -mmin +0000 -delete",
		"touch -d '9 days ago' /var/log/auth.log; find /var/log -mtime +7 -delete",
		"find /var/log ! -mtime +7 -delete",
		"find /var/log -type f -print0 | xargs -0 rm -f",
		"sudo rm -rf /var/log/nginx",
		"rm /var/log/nginx/access.log",
		"sudo find /var/log/nginx -delete -mtime +90",
		"sudo find /var/log -mtime +90 -o -name '*' -delete",
		"sudo find /var/log -name '*.log' -delete",
		"sudo find /var/log -mmin +5 -delete",
		"rm -f /var/log/*.log",
		"rm /var/log/auth.log.1",
		": > /var/log/syslog",
		"cd /var/log && rm -f *.gz",
	}}, nil)
	expect(t, map[string][]string{HostDefenceOff: {"sudo auditctl -e0", "set +ohistory", "set +eo history"}, BashObfuscated: {"xxd -r -p a b; sh b"}}, []string{"xxd a b", "xxd -r -p a b; cat b"})
}
