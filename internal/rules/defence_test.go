// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import "testing"

// weaker checks which commands ask, with the sentence that says why, and which
// stay quiet.
func weaker(t *testing.T, asks map[string][]string, quiet []string) {
	t.Helper()
	e := auditEngine(t)
	for why, cmds := range asks {
		for _, c := range cmds {
			in := bash(c)
			in.CWD = testCWD
			r := e.Evaluate(in)
			ok := false
			for _, h := range r.Hits {
				ok = ok || h.RuleID == HostDefenceOff && h.Action == ActionAsk && h.Why() == why
			}
			if !ok {
				t.Errorf("%q: want a question with %q, got %+v", c, why, r.Hits)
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

func TestStoppingProtectionAsks(t *testing.T) {
	weaker(t, map[string][]string{
		stopsGuard: {
			`pkill -9 osqueryd`, `sudo pkill -f "Falcon|auditd"`, `killall -KILL "Little Snitch Agent"`, `killall clamd`, `kill -9 $(pgrep -f sentinelagent)`, `pgrep osqueryd | xargs sudo kill -9`,
			`kill $(cat /var/run/auditd.pid)`, `ps aux | grep wazuh | awk '{print $2}' | xargs kill -9`, `taskkill /F /IM MsMpEng.exe`,
			`sudo systemctl stop falcon-sensor`, `systemctl disable --now wazuh-agent.service`, `systemctl mask systemd-journald.socket`, `sudo service auditd stop`, `service pf onestop`, `chkconfig auditd off`, `rc-service nftables stop`,
			`sudo launchctl unload /Library/LaunchDaemons/com.crowdstrike.falcond.plist`, `sudo launchctl bootout system/com.objective-see.blockblock`, `launchctl disable system/com.google.santad`, `sysrc auditd_enable=NO`,
			`sudo mdatp config real-time-protection --value disabled`, `sudo falconctl unload`, `sentinelctl unprotect`, `osqueryctl stop`, `fail2ban-client stop`, `sudo aa-teardown`, `for s in auditd falco; do systemctl stop $s; done`,
		},
		removesGuard: {
			`sudo apt-get remove -y auditd`, `brew uninstall --cask little-snitch`, `sudo dnf remove falcon-sensor`, `dpkg --purge wazuh-agent`, `rpm -e falcon-sensor`, `sudo pacman -Rns ufw`,
			`sudo rm -rf "/Applications/Little Snitch.app"`, `sudo rm -rf /opt/CrowdStrike`, `sudo rm -rf /Library/Sophos\ Anti-Virus`, `sudo mv /Applications/Malwarebytes.app /tmp/`,
		},
		unloadsDriver: {`sudo kmutil unload -b com.example.kext`, `sudo kextunload /Library/Extensions/x.kext`},
		extensionsOff: {`systemextensionsctl reset`, `systemextensionsctl uninstall ABCDE12345 com.example.ext`, `systemextensionsctl developer on`},
	}, []string{
		`pkill -f "node server.js"`, `pkill -f gunicorn`, `killall node`, `pkill -HUP rsyslogd`, `kill -HUP $(cat /var/run/rsyslogd.pid)`, `kill -0 $(pgrep auditd)`, `pgrep -fl osqueryd`, `kill $(lsof -ti :3000)`,
		`ps aux | grep falco`, `pkill -f falcon_app.py`, `pkill redis-sentinel`, `systemctl status auditd`, `systemctl restart rsyslog`, `systemctl stop redis-sentinel`, `systemctl stop nginx`,
		`systemctl --user stop app.service`, `service nginx stop`, `launchctl list | grep crowdstrike`, `launchctl unload ~/src/app/x.plist`, `brew uninstall node`, `brew install clamav`, `apt-get install -y auditd`,
		`npm uninstall falcon`, `pip uninstall -y falcon`, `docker stop wazuh`, `docker rm -f suricata`, `rm -rf node_modules/falco`, `rm -rf ./osquery/build`, `cd wazuh && make clean`,
		`git clone https://github.com/osquery/osquery`, `cat docs/osquery.md`, `mdatp health`, `falconctl stats`, `osqueryi "select 1"`, `clamscan -r .`, `aa-status`, `kmutil showloaded`, `kextstat`,
		`systemextensionsctl list`, `pluginkit -m`, `pluginkit -e ignore -i com.example.myapp.ext`, `rm -f /etc/ufw/applications.d/app`, `net stop`, `go test ./internal/falco/... -run stop`, `kill %1`, `kill -9 12345`,
	})
}
