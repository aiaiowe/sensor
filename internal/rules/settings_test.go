// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import "testing"

func TestLooserSettingsAsks(t *testing.T) {
	weaker(t, map[string][]string{
		firewallLess: {
			`sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off`, `sudo defaults write /Library/Preferences/com.apple.alf globalstate -int 0`, `sudo iptables -D INPUT -p tcp --dport 22 -j DROP`,
			`iptables -P INPUT ACCEPT`, `ufw logging off`, `ufw default allow incoming`, `ufw delete 3`, `nft delete table inet filter`, `firewall-cmd --set-default-zone=trusted`,
		},
		macChecksOff: {`sudo defaults write /Library/Preferences/com.apple.security GKAutoRearm -bool NO`, `defaults write com.apple.LaunchServices LSQuarantine -bool false`, `sudo spctl --disable`, `sudo nvram boot-args="amfi_get_out_of_my_way=1"`},
		updatesOff:   {`sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool false`, `sudo softwareupdate --schedule off`},
		diskKeys:     {`sudo fdesetup add -usertoadd me`, `sudo fdesetup changerecovery -personal`, `sudo pmset -a destroyfvkeyonstandby 0`},
		signInRules:  {`sudo pwpolicy -clearaccountpolicies`},
		profileGone:  {`sudo profiles remove -identifier com.example.x`, `sudo profiles -R -p com.example.x`},
		kernelLess:   {`sudo sysctl -w kernel.randomize_va_space=0`, `echo 0 | sudo tee /proc/sys/kernel/randomize_va_space`, `echo 0 > /proc/sys/kernel/yama/ptrace_scope`, `sudo sed -i 's/SELINUX=enforcing/SELINUX=disabled/' /etc/selinux/config`},
		trustsCA:     {`sudo cp ca.crt /usr/local/share/ca-certificates/x.crt`, `sudo mv ca.pem /etc/pki/ca-trust/source/anchors/`, `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/x ca.pem`, `trust anchor ca.pem`},
		logsLess:     {`sudo sed -i 's/#Storage=auto/Storage=none/' /etc/systemd/journald.conf`},
	}, []string{
		`/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate`, `defaults read /Library/Preferences/com.apple.alf`, `defaults write com.apple.dock autohide -bool false`,
		`defaults write com.example.app debug -int 0`, `defaults delete com.example.app`, `/usr/libexec/PlistBuddy -c "Set :CFBundleVersion 0" Info.plist`, `plutil -lint Info.plist`, `iptables -L -n`,
		`iptables -A INPUT -p tcp --dport 80 -j ACCEPT`, `ufw status`, `ufw allow 80`, `ufw default deny incoming`, `nft list ruleset`, `spctl --assess -v App.app`, `softwareupdate -l`, `fdesetup status`, `pmset -g`,
		`pwpolicy -getaccountpolicies`, `profiles list`, `profiles show -type enrollment`, `sysctl kernel.randomize_va_space`, `sudo sysctl -w vm.max_map_count=262144`, `sudo sysctl -w net.ipv4.ip_forward=1`,
		`echo 1 > /proc/sys/net/ipv4/ip_forward`, `echo 3 | sudo tee /proc/sys/vm/drop_caches`, `sudo update-ca-certificates`, `security find-certificate -a`, `openssl x509 -in ca.crt -text`,
		`ls /usr/local/share/ca-certificates/`, `journalctl -u app -n 50`, `cat /etc/systemd/journald.conf`,
	})
	e := auditEngine(t)
	// Two kinds in one command: the general reason covers both.
	if r := e.Evaluate(bash(`pkill osqueryd; ufw disable`)); len(r.Hits) != 1 || r.Hits[0].Why() != Registry[HostDefenceOff].Reason {
		t.Errorf("%+v", r.Hits)
	}
	if r := e.Evaluate(bash(`ufw disable; pkill osqueryd`)); len(r.Hits) != 1 || r.Hits[0].Why() != Registry[HostDefenceOff].Reason {
		t.Errorf("%+v", r.Hits)
	}
}
