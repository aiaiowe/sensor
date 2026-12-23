// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func ids(hits []Hit) []string {
	var out []string
	for _, h := range hits {
		out = append(out, h.IndicatorID)
	}
	return out
}

func TestMatch(t *testing.T) {
	salt := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	f := &Feed{Type: FeedType, Serial: 1, Tier: "network", Salt: salt, Indicators: []Indicator{
		{ID: "A", Type: TypeDest, MatchForm: "plain", Match: Match{Host: "evil.example"}, Action: "deny"},
		{ID: "B", Type: TypeDest, MatchForm: "plain", Match: Match{IPCIDR: "203.0.113.0/24"}, Action: "ask"},
		{ID: "C", Type: TypeDest, MatchForm: "hashed", Match: Match{SHA256: HashValue(salt, "dest:host:hidden.example")}, Action: "deny"},
		{ID: "D", Type: TypeDest, MatchForm: "hashed", Match: Match{SHA256: HashValue(salt, "dest:ip:198.51.100.7")}, Action: "deny"},
		{ID: "E", Type: TypePackage, MatchForm: "plain", Match: Match{Ecosystem: "npm", Name: "reqeusts-async", Versions: []string{"1.0.2"}}, Action: "deny"},
		{ID: "F", Type: TypePackage, MatchForm: "hashed", Match: Match{Ecosystem: "pypi", SHA256: HashValue(salt, "package:pypi:torch-utils-ai")}, Action: "ask"},
		{ID: "G", Type: TypeDest, MatchForm: "plain", Match: Match{Host: "revoked.example"}, Action: "deny", Revoked: true},
		{ID: "H", Type: TypeDest, MatchForm: "plain", Match: Match{Host: "old.example"}, Action: "deny", Expires: t0.Add(-time.Hour)},
		{ID: "I", Type: TypeMCPServer, MatchForm: "plain", Match: Match{SHA256: salt}, Action: "deny"},
		{ID: "J", Type: TypeExtension, MatchForm: "plain", Match: Match{Ecosystem: "openvsx", Name: "honest.tool", Versions: []string{"1.8.12"}}, Action: "ask"},
		{ID: "K", Type: TypeExtension, MatchForm: "hashed", Match: Match{Ecosystem: "vscode", SHA256: HashValue(salt, "extension:vscode:evil.theme")}, Action: "ask"},
		{ID: "L", Type: TypeExtension, MatchForm: "plain", Match: Match{Ecosystem: "jetbrains", Name: "evil.theme"}, Action: "ask"},
	}}
	s := NewSet(f, t0)
	if s.Active != 8 || s.Unmatched != 2 {
		t.Fatalf("active=%d unmatched=%d", s.Active, s.Unmatched)
	}
	hosts := map[string][]string{
		"evil.example":       {"A"},
		"a.b.EVIL.example.":  {"A"},
		"notevil.example":    nil,
		"203.0.113.9":        {"B"},
		"[203.0.113.9]":      {"B"},
		"203.0.114.1":        nil,
		"cdn.hidden.example": {"C"},
		"198.51.100.7":       {"D"},
		"revoked.example":    nil,
		"old.example":        nil,
		"example":            nil,
	}
	for h, want := range hosts {
		if got := ids(s.MatchHost(h)); !reflect.DeepEqual(got, want) {
			t.Errorf("MatchHost(%q) = %v, want %v", h, got, want)
		}
	}
	pkgs := map[Package][]string{
		{"npm", "reqeusts-async", "1.0.2"}:   {"E"},
		{"npm", "reqeusts-async", ""}:        {"E"},
		{"npm", "reqeusts-async", "1.0.3"}:   nil,
		{"pypi", "reqeusts-async", ""}:       nil,
		{"pypi", "torch-utils-ai", "2.0"}:    {"F"},
		{"openvsx", "honest.tool", "1.8.12"}: {"J"},
		{"openvsx", "honest.tool", ""}:       {"J"},
		{"openvsx", "honest.tool", "1.8.14"}: nil,
		{"vscode", "honest.tool", "1.8.12"}:  nil,
		{"vscode", "evil.theme", "3.0.0"}:    {"K"},
		{"openvsx", "evil.theme", ""}:        nil,
	}
	for p, want := range pkgs {
		if got := ids(s.MatchPackage(p)); !reflect.DeepEqual(got, want) {
			t.Errorf("MatchPackage(%v) = %v, want %v", p, got, want)
		}
	}
	var nilSet *Set
	if nilSet.MatchHost("evil.example") != nil || nilSet.MatchPackage(Package{}) != nil {
		t.Error("nil set matched")
	}
}

func TestPackagesInCommand(t *testing.T) {
	cases := map[string][]Package{
		"npm install reqeusts-async@1.0.2":                 {{"npm", "reqeusts-async", "1.0.2"}},
		"npm i -f -D @evil/pkg@2 left-pad":                 {{"npm", "@evil/pkg", "2"}, {"npm", "left-pad", ""}},
		"cd app && sudo npm i --registry https://r x":      {{"npm", "x", ""}},
		"pip install -r requirements.txt Torch_Utils==1.0": {{"pypi", "torch-utils", "1.0"}},
		"python3 -m pip install 'requests[socks]>=2'":      {{"pypi", "requests", ""}},
		"uv add Django": {{"pypi", "django", ""}},
		"pip install ./local.whl https://x/y.tar.gz": nil,
		"go get github.com/evil/mod@v1.2.3":          {{"go", "github.com/evil/mod", "v1.2.3"}},
		"go install golang.org/x/tools/gopls@latest": {{"go", "golang.org/x/tools/gopls", ""}},
		"cargo add serde@1.0":                        {{"cargo", "serde", "1.0"}},
		"gem install -v 1.2 rails":                   {{"rubygems", "rails", ""}},
		"FOO=1 yarn add lodash; echo npm install no": {{"npm", "lodash", ""}},
		"npx create-evil-app":                        {{"npm", "create-evil-app", ""}},
		"echo pip install x":                         nil,
		"npm install":                                nil,
		"npm i github:user/repo":                     nil,
	}
	for cmd, want := range cases {
		if got := PackagesInCommand(cmd); !reflect.DeepEqual(got, want) {
			t.Errorf("PackagesInCommand(%q) = %v, want %v", cmd, got, want)
		}
	}
}

func TestExtensionsInCommand(t *testing.T) {
	cases := map[string][]Package{
		"code --install-extension Evil.Theme":                                                            {{"vscode", "evil.theme", ""}},
		"code --install-extension=evil.theme@1.2.3 --force":                                              {{"vscode", "evil.theme", "1.2.3"}},
		"code --force --install-extension a.b --install-extension 'c.d@prerelease'":                      {{"vscode", "a.b", ""}, {"vscode", "c.d", ""}},
		"cursor --install-extension a.b && code-insiders --install-extension a.b":                        {{"openvsx", "a.b", ""}, {"vscode", "a.b", ""}},
		"sudo -u dev /usr/bin/codium --install-extension a.b":                                            {{"openvsx", "a.b", ""}},
		`"/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code" --install-extension a.b`: {{"vscode", "a.b", ""}},
		"/Applications/Cursor.app/Contents/Resources/app/bin/code --install-extension a.b":               {{"openvsx", "a.b", ""}},
		`bash -c "windsurf --install-extension a.b"`:                                                     {{"openvsx", "a.b", ""}},
		"~/.local/bin/code-server --install-extension a.b":                                               {{"openvsx", "a.b", ""}},
		"flatpak run com.visualstudio.code --install-extension a.b":                                      {{"vscode", "a.b", ""}},
		"npx ovsx get a.b -v 1.8.12 -o x.vsix":                                                           {{"openvsx", "a.b", "1.8.12"}},
		"ovsx get -t linux-x64 a.b":                                                                      {{"openvsx", "a.b", ""}},
		"ovsx publish a.b":                                                                               nil,
		"code --install-extension evil.theme-1.0.0.vsix":                                                 nil,
		"code --install-extension ./evil.theme-1.0.0.vsix":                                               nil,
		"code --install-extension evil.vsix":                                                             {{"vscode", "evil.vsix", ""}},
		"code --install-extension":                                                                       nil,
		"code --uninstall-extension a.b":                                                                 nil,
		"code --list-extensions; code src/a.b":                                                           nil,
		"echo --install-extension a.b":                                                                   nil,
		"code --install-extension $EXT":                                                                  nil,
	}
	for cmd, want := range cases {
		if got := ExtensionsInCommand(cmd); !reflect.DeepEqual(got, want) {
			t.Errorf("ExtensionsInCommand(%q) = %v, want %v", cmd, got, want)
		}
		if got := PackagesInCommand(cmd); len(got) > 0 && !strings.HasPrefix(cmd, "npx") {
			t.Errorf("PackagesInCommand(%q) = %v", cmd, got)
		}
	}
}
