// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import "slices"

const (
	newAccount   = "This creates an account on this computer, or changes one."
	rootAccount  = "This turns on the root account, which may do everything on this computer."
	signInSteps  = "This changes which checks this computer makes before it gives a program more rights."
	kernelDriver = "This loads code into the kernel, which has full control of this computer."
)

// adminToo finds more commands that give rights, on macOS and BSD.
func (j *judge) adminToo() {
	c := j.c
	says := func(ok bool, why string) {
		if ok {
			j.f.addSays(HostPrivilege, why)
		}
	}
	switch c.Name() {
	case "sysadminctl":
		says(c.Has("-addUser", "-resetPasswordFor", "-newPassword", "-deleteUser", "-admin", "-secureTokenOn"), newAccount)
	case "dsenableroot":
		says(!c.Has("-d"), rootAccount)
	case "pw": // FreeBSD
		ops := texts(operands(c))
		says(len(ops) > 1 && (slices.Contains([]string{"useradd", "usermod", "groupadd", "groupmod"}, ops[0]) ||
			slices.Contains([]string{"user", "group"}, ops[0]) && slices.Contains([]string{"add", "mod"}, ops[1]) ||
			slices.Contains([]string{"add", "mod"}, ops[0]) && slices.Contains([]string{"user", "group"}, ops[1])), newAccount)
	case "security":
		says(c.Has("authorizationdb") && c.Has("write", "remove"), signInSteps)
	case "kmutil":
		says(c.Has("load", "configure-boot"), kernelDriver)
	case "kextutil":
		says(!c.Has("-n", "-no-load"), kernelDriver)
	}
}
