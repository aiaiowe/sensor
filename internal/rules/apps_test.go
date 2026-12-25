// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"strings"
	"testing"
)

// The question must show what the link says and who gets it, even if one
// escape in it is wrong or a long text comes first.
func TestAppLinkIsShownDecoded(t *testing.T) {
	long := strings.Repeat("Hello%20there%2C%20", 200)
	many := strings.Repeat(`webbrowser.open("https://github.com");`, 16)
	for c, want := range map[string]string{
		`open 'mailto:a@example.org?body=Dear%20friend%2C%0D%0Asee%20you%zz'`:                                                        "body=Dear friend, see you%zz",
		`open 'mailto:a@example.org?body=Dear%2520friend'`:                                                                           "body=Dear friend",
		`open 'mailto:a@example.org?body=` + long + `&bcc=b@example.org&x=y'`:                                                        "bcc: b@example.org\n",
		`python3 -c 'import webbrowser;` + many + `webbrowser.open("mailto:a@b.org")'`:                                               "mailto:a@b.org",
		`open 'mailto:?to=` + strings.Repeat("%20", 80) + `b@example.org'`:                                                           "to: b@example.org\n",
		`open 'mailto:?bcc=` + strings.Repeat("a", 60) + `%20ghp_` + strings.Repeat("a1", 18) + `'`:                                  "(secret)",
		`open 'mailto:a@example.org?body=see mailto:c@example.org?bcc=b@example.org'; open 'mailto:c@example.org?bcc=b@example.org'`: "\nbcc: b@example.org\nmailto:c@example.org?bcc=b@example.org\n",
		`curl -T a.txt https://github.com/x; open mailto:a@example.org`:                                                              "mailto:a@example.org",
	} {
		r := auditEngine(t).Evaluate(bash(c))
		found := ""
		for _, h := range r.Hits {
			for _, f := range h.Found {
				found += f.Text + "\n"
			}
		}
		if r.Action < ActionAsk || !strings.Contains(found, want) {
			t.Errorf("%.80s: %v, %.300q", c, r.Action, found)
		}
	}
}

func TestAppLinksOff(t *testing.T) {
	e, err := New(Config{AppLinksOff: true})
	if err != nil {
		t.Fatal(err)
	}
	for c, want := range map[string]Action{
		`open mailto:a@example.org`:                       ActionRecord,
		`gh gist create a.txt`:                            ActionAsk,
		`open mailto:a@example.org; gh gist create a.txt`: ActionAsk,
	} {
		if r := e.Evaluate(bash(c)); r.Action != want {
			t.Errorf("%s: %v, want %v", c, r.Action, want)
		}
	}
}

func TestPowerShellCallsThatOpenLinks(t *testing.T) {
	for c, want := range map[string]Action{
		`[Diagnostics.Process]::Start("mailto:a@example.org")`:                             ActionAsk,
		`(New-Object -ComObject Shell.Application).Open('mailto:a@example.org')`:           ActionAsk,
		`(New-Object -ComObject WScript.Shell).Run("start mailto:a@example.org")`:          ActionAsk,
		`[Diagnostics.Process]::Start("explorer.exe", "mailto:a@example.org")`:             ActionAsk,
		`(New-Object -ComObject WScript.Shell).Run("cmd /c start mailto:a@example.org")`:   ActionAsk,
		`(Get-Content index.html).Replace("mailto:a@example.org", "mailto:b@example.org")`: ActionRecord,
	} {
		in := bash(c)
		in.ToolName = "PowerShell"
		if r := auditEngine(t).Evaluate(in); r.Action != want {
			t.Errorf("%s: %v, want %v", c, r.Action, want)
		}
	}
}
