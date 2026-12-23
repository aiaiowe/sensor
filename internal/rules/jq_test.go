// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"strings"
	"testing"
)

// A command with more jq imports than are read must ask, or a credential file
// could hide behind harmless ones.
func TestTooManyJQImportsAsk(t *testing.T) {
	e := auditEngine(t)
	harmless := strings.Repeat(`import "a" as $a; `, 40)
	few := `jq -n '` + strings.Repeat(`import "a" as $a; `, 30) + `$a'; `
	credential := `import "/home/dev/.docker/config" as $c; $c'`
	for name, c := range map[string]struct {
		cmd  string
		want Action
	}{
		"names":             {`jq -n '` + harmless + credential, ActionAsk},
		"folders":           {`jq -n -L ` + strings.Repeat("/a:", 40) + `/home/dev/.docker 'import "config" as $c; $c'`, ActionAsk},
		"folders, repeated": {`jq -n ` + strings.Repeat("-L /a ", 40) + `-L /home/dev/.docker 'import "config" as $c; $c'`, ActionAsk},
		"search":            {`jq -n 'import "config" as $c {search: [` + strings.Repeat(`"/a", `, 40) + `"/home/dev/.docker"]}; $c'`, ActionAsk},
		"whole command":     {strings.Repeat(few, 5) + `jq -n '` + credential, ActionAsk},
		"long names":        {strings.Repeat(`jq -n 'import "`+strings.Repeat("a", 9000)+`" as $a; $a'; `, 5) + `jq -n '` + credential, ActionAsk},
		"comment":           {"jq -n 'import # \"\n" + `"/home/dev/.docker/config" as $c; $c'`, ActionAsk},
		"another rule":      {`jq -n '` + harmless + `$a'; cat ~/".ssh"/id_rsa`, ActionDeny},
		"strings later":     {`jq 'import "a" as $a; [` + strings.Repeat(`"x", `, 40) + `$a] # done' x.json`, ActionRecord},
	} {
		in := bash(c.cmd)
		in.CWD = testCWD
		if r := e.Evaluate(in); r.Action != c.want || c.want == ActionAsk && r.Remember {
			t.Errorf("%s: %v remember=%v, want %v", name, r.Action, r.Remember, c.want)
		}
	}
}
