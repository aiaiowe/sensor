// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

var bad = []string{"2.3-46ubuntu1", "2.3-50ubuntu1", "2.3-53"}

func systemSet(fixed bool) *Set {
	in := []Indicator{
		{ID: "A", Type: TypeSystemPackage, MatchForm: "plain", Action: "deny", Severity: 95, Match: Match{Ecosystem: "ubuntu:26.10", Name: "anacron", Versions: bad}},
		{ID: "B", Type: TypeBaseImageOld, MatchForm: "plain", Match: Match{Ecosystem: "docker", Name: "ubuntu", Versions: []string{"20.04", "focal", "18.04"}}},
		{ID: "C", Type: TypeBaseImageCurrent, MatchForm: "plain", Match: Match{Ecosystem: "docker", Name: "ubuntu", Versions: []string{"26.04"}}},
		{ID: "D", Type: TypeBaseImageOld, MatchForm: "plain", Match: Match{Ecosystem: "docker", Name: "python", Versions: []string{"3.8", "2"}}},
		{ID: "E", Type: TypeSystemPackage, MatchForm: "plain", Match: Match{Ecosystem: "templeos:5", Name: "x", Versions: bad}},
		{ID: "F", Type: TypeBaseImageOld, MatchForm: "sha256", Match: Match{SHA256: "00"}},
	}
	if fixed {
		in = append(in, Indicator{ID: "G", Type: TypeSystemPackageFixed, MatchForm: "plain", Match: Match{Ecosystem: "ubuntu:26.10", Name: "anacron", Versions: []string{"2.3-50ubuntu1.1"}}})
	}
	return NewSet(&Feed{Type: FeedType, Indicators: in}, time.Now())
}

// commands splits as a shell would, for the plain forms here.
func commands(s *SystemScan, cmd string) (out []SystemPackage) {
	for _, part := range regexp.MustCompile(`&&|;`).Split(cmd, -1) {
		var w []string
		for _, x := range regexp.MustCompile(`(?:'[^']*'|[^\s'])+`).FindAllString(part, -1) {
			w = append(w, strings.ReplaceAll(x, "'", ""))
		}
		for len(w) > 0 && (w[0] == "sudo" || strings.HasPrefix(w[0], "DEBIAN")) {
			w = w[1:]
		}
		out = append(out, s.Command(w)...)
	}
	return out
}

func TestMatchSystem(t *testing.T) {
	here := Distro{ID: "ubuntu", Names: []string{"26.10", "stonking"}}
	for _, c := range []struct {
		cmd   string
		on    Distro
		fixed bool
		want  string // ask, stale or ""
	}{
		{"sudo apt-get install -y anacron", here, false, "ask"},
		{"sudo apt-get install -y anacron", here, true, "stale"},
		{"apt-get update && apt-get install -y anacron", here, true, ""},
		{"apt update; apt install anacron", here, false, "ask"},
		{"apt install curl anacron:amd64", here, false, "ask"},
		{"apt install anacron", Distro{ID: "ubuntu", Names: []string{"24.04"}}, false, ""},
		{"apt install anacron", Distro{}, false, ""},
		{"apt install anacron=2.3-50ubuntu1", Distro{}, true, "ask"},
		{"apt install anacron=1:2.3-53+b2", Distro{ID: "debian"}, true, "ask"},
		{"apt update && apt install anacron=2.3-50ubuntu1.1", here, true, ""}, // the repair sorts between bad ones
		{"apt install anacron=2.3-50ubuntu1.1", here, true, ""},
		{"apt update && apt install anacron=2.3-50*", here, true, ""},
		{"apt update && apt install 'anacron=2.3-46*'", here, true, "ask"},
		{"apt install --only-upgrade anacron", here, false, ""},
		{"apt upgrade", here, false, ""},
		{"apt-get remove anacron", here, false, ""},
		{"apt install curl anacron-", here, false, ""},
		{"apt install -t anacron curl", here, false, ""},
		{"apt install ./anacron", here, false, ""},
		{"apk add anacron", here, false, ""},
		{"dnf install anacron-2.3-53", here, false, ""}, // another family's version
		{"apt install anacron/stonking", here, false, "ask"},
		{"apt install anacron+", here, false, "ask"},
		{"apt install --only-upgrade anacron=2.3-53", here, true, "ask"},
		{"apt reinstall anacron=2.3-53", here, true, "ask"},
		{"apt install --update anacron", here, true, ""},
		{"apt install -Uy anacron", here, true, ""},
		{"apt install --dry-run anacron", here, false, ""},
		{"apt install -ys anacron", here, false, ""},
		{"apt install -s --simulate=false anacron", here, false, "ask"},
		{"apt install -y -s -o APT::Get::Simulate=False anacron", here, false, "ask"},
		{"apt --with-source info install anacron", here, false, "ask"},
		{"apt install -y libs+ ./anacron.deb", here, false, ""},
		{"echo anacron", here, false, ""},
	} {
		scan, got := SystemScan{Distro: c.on}, ""
		set := systemSet(c.fixed)
		for _, p := range commands(&scan, c.cmd) {
			m := set.MatchSystem(p)
			if len(m.Hits) > 0 {
				got = "ask"
				if m.Hits[0].Action != "ask" {
					t.Errorf("%s: action %s", c.cmd, m.Hits[0].Action)
				}
			} else if m.Stale {
				got = "stale"
			}
		}
		if got != c.want {
			t.Errorf("%s on %v, repaired %v: %q, want %q", c.cmd, c.on, c.fixed, got, c.want)
		}
	}
}

func TestSystemPackageNames(t *testing.T) {
	for cmd, want := range map[string]string{
		"apk add --no-cache -t deps xz~=5.6 'xz>5.1' curl@edge": "xz 5.6* fresh; xz  fresh; curl  fresh",
		"dnf -y install xz-libs-5.6.0-1.fc41.x86_64 git":        "xz-libs-5.6.0-1.fc41  fresh; xz-libs 5.6.0-1.fc41 fresh; xz-libs-5.6.0 1.fc41 fresh; git  fresh", // the end of the name is a guess
		"zypper -n in xz":                                             "xz  fresh",
		"apt-get install -o Dpkg::Use-Pty=0 -y xz":                    "xz ",
		"DEBIAN_FRONTEND=noninteractive apt-get -qq install $PKGS xz": "xz ",
		"pip install apt":                                             "",
	} {
		var got []string
		for _, p := range commands(new(SystemScan), cmd) {
			s := p.Name + " " + p.Version
			if p.Refreshed {
				s += " fresh"
			}
			got = append(got, s)
		}
		if g := strings.Join(got, "; "); g != want {
			t.Errorf("%s: %q, want %q", cmd, g, want)
		}
	}
}

// Every way to name a version that the package managers take.
func TestSystemVersions(t *testing.T) {
	set := NewSet(&Feed{Type: FeedType, Indicators: []Indicator{
		{ID: "1", Type: TypeSystemPackage, MatchForm: "plain", Match: Match{Ecosystem: "ubuntu:26.10", Name: "anacron", Versions: []string{"2.3-53"}}},
		{ID: "2", Type: TypeSystemPackage, MatchForm: "plain", Match: Match{Ecosystem: "fedora:41", Name: "xz", Versions: []string{"5.6.1-1.fc41"}}},
		{ID: "3", Type: TypeSystemPackage, MatchForm: "plain", Match: Match{Ecosystem: "opensuse-tumbleweed:20240328", Name: "xz", Versions: []string{"5.6.1-1.1"}}},
		{ID: "4", Type: TypeSystemPackage, MatchForm: "plain", Match: Match{Ecosystem: "alpine:edge", Name: "xz", Versions: []string{"5.6.1-r0"}}},
	}}, time.Now())
	on := map[string]Distro{"apt": {ID: "ubuntu", Names: []string{"26.10"}}, "dnf": {ID: "fedora", Names: []string{"41"}}, "yum": {ID: "fedora", Names: []string{"41"}}}
	for cmd, want := range map[string]bool{
		"apt satisfy -y 'anacron (= 2.3-53)'":                   true,
		"apt satisfy -y 'curl (>= 1), anacron:amd64 (=2.3-53)'": true,
		"apt satisfy 'anacron (= 2.3-54)'":                      false,
		"apt install 'anacron=2.3-[5]3'":                        true,
		"apt install 'anacron=2.3-5?'":                          true,
		"apt install 'anacron=2.3-4?'":                          false,
		"apt dist-upgrade -y anacron=2.3-53":                    true,
		"apt upgrade -y anacron":                                false,
		"apt remove -y anacron+":                                true,
		"apt remove -y anacron":                                 false,
		"apt purge anacron=2.3-53":                              false,
		"apt search install anacron":                            false,
		"dnf install xz-5.6.1":                                  true,
		"dnf install xz-5.6.1-1.fc41":                           true,
		"dnf install 'xz-5.6.*'":                                true,
		"dnf install xz-5.6.2":                                  false,
		"dnf install xz.x86_64":                                 true,
		"dnf in xz":                                             true,
		"dnf install-nevra xz-0:5.6.1-1.fc41.x86_64":            true,
		"dnf upgrade xz-5.6.1-1.fc41":                           true,
		"dnf upgrade xz":                                        false,
		"dnf swap foo xz-5.6.1":                                 true,
		"dnf remove xz":                                         false,
		"dnf --enablerepo install remove xz":                    false,
		"yum install -t xz-5.6.1":                               true,
		"yum localinstall xz-5.6.1":                             true,
		"zypper in xz=5.6.1-1.1":                                true,
		"zypper in 'xz = 5.6.1-1.1'":                            true,
		"zypper in 'xz>=5.4'":                                   false, // on an unknown release
		"zypper in -t package xz=5.6.1":                         true,
		"apk -t update add xz=5.6.1-r0":                         true,
		"apk upgrade xz=5.6.1-r0":                               true,
		"apk add xz@edge=5.6.1-r0":                              true,
		"dnf --downloaddir info install xz-5.6.1":               true,
		"zypper -C list in xz=5.6.1":                            true,
		"apk upgrade xz":                                        false,
	} {
		got := false
		scan := SystemScan{Distro: on[cmd[:3]]}
		for _, p := range commands(&scan, cmd) {
			got = got || len(set.MatchSystem(p).Hits) > 0
		}
		if got != want {
			t.Errorf("%s: %v", cmd, got)
		}
	}
}

func TestRunDistro(t *testing.T) {
	for cmd, want := range map[string]string{
		"docker run --name alpine --hostname debian ubuntu:26.10 x": "ubuntu",
		"docker run -it --rm -p80:80 -v /a:/b -e A=b debian:13":     "debian",
		"docker run -itv /a:/b --privileged alpine:3.23 apt":        "alpine",
		"docker run --network=host -d me/app ubuntu":                "",
		"podman run --unsetenv-all ubuntu:26.10 x":                  "ubuntu", "docker --context run run ubuntu:26.10 x": "ubuntu",
		"docker run": "", "docker exec ubuntu apt": "",
	} {
		if d := RunDistro(strings.Fields(cmd)); d.ID != want {
			t.Errorf("%s: %q, want %q", cmd, d.ID, want)
		}
	}
}

func TestOldImage(t *testing.T) {
	s := systemSet(true)
	for ref, want := range map[string]string{
		"ubuntu:20.04": "ubuntu:20.04ubuntu:26.04", "docker.io/library/ubuntu:focal-20240101": "ubuntu:focalubuntu:26.04", "registry.hub.docker.com/library/ubuntu:20.04": "ubuntu:20.04ubuntu:26.04", "UBUNTU:18.04@sha256:00": "ubuntu:18.04ubuntu:26.04",
		"python:3.8.19-slim": "python:3.8", "python:2.7": "python:2", "python:3.80": "", "python:3": "", "python": "", "ubuntu:latest": "",
		"ubuntu:26.04": "", "ghcr.io/me/ubuntu:20.04": "", "public.ecr.aws/docker/library/python:v3.8": "python:3.8", "localhost:5000/ubuntu": "",
	} {
		release, use := s.OldImage(ref)
		if release+use != want {
			t.Errorf("%s: %q %q, want %q", ref, release, use, want)
		}
	}
	if s.Unmatched != 2 {
		t.Errorf("unmatched %d", s.Unmatched)
	}
	if release, _ := (*Set)(nil).OldImage("ubuntu:20.04"); release != "" {
		t.Error("nil set")
	}
}

func TestOSRelease(t *testing.T) {
	d := OSRelease("ID=alpine\nVERSION_ID=3.23.8\n")
	if d.ID != "alpine" || fmt.Sprint(d.Names) != "[3.23.8 3.23]" {
		t.Errorf("%+v", d)
	}
	if d = OSRelease("NAME=x\nID=ubuntu\nVERSION_ID=\"26.10\"\nVERSION_CODENAME=stonking"); fmt.Sprint(d) != "{ubuntu [26.10 stonking]}" {
		t.Errorf("%+v", d)
	}
}
