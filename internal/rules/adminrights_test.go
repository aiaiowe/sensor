// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import "testing"

func TestAdminRightsOnMacAndBSDAsk(t *testing.T) {
	expect(t, map[string][]string{HostPrivilege: {
		`sudo sysadminctl -addUser x -password y -admin`, `sysadminctl -resetPasswordFor me -newPassword x`, `dsenableroot`, `dsenableroot -u me -p x -r y`, `pw useradd x -g wheel`, `echo x | pw mod user x -h 0`, `pw usermod x -G wheel`,
		`sudo security authorizationdb write system.login.console < x.plist`, `sudo kmutil load -p /Library/Extensions/x.kext`, `kmutil configure-boot -c x -v /`, `echo x | sudo tee /etc/doas.conf`,
	}}, []string{`sysadminctl -secureTokenStatus me`, `dsenableroot -d`, `pw usershow me`, `pw lock x`, `security authorizationdb read system.login.console`, `kmutil inspect`, `cat /etc/doas.conf`, `pwd`})
}
