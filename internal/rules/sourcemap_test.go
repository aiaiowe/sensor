// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const mapStart = "//# sourceMappingURL=data:application/json;charset=utf-8;base64,"

// realMap is a map as a build tool writes it, for sources of n lines each.
func realMap(content string, more string) string {
	c, _ := json.Marshal(content)
	m := strings.TrimSuffix(strings.Repeat("AACA,IAAA;", strings.Count(content, "\n")), ";")
	return base64.StdEncoding.EncodeToString(fmt.Appendf(nil, `{"version":3,"sources":["../src/a.ts"],"sourcesContent":[%s],"names":["add","sum"],"mappings":"%s"%s}`, c, m, more))
}

const honest = "function add(a, b) {\n  return a + b; // the sum\n}\n"

func TestSourceMapPasses(t *testing.T) {
	e := auditEngine(t)
	src := strings.Repeat(honest, 400)
	run := src + "const {execSync}=require('child_process');const f=process.argv[1];Buffer.from(f);fs.readFileSync(__filename);eval('1');\n"
	for name, text := range map[string]string{
		"last line":         run + mapStart + realMap(src, "") + "\n",
		"a support library": run + "const re=/sourceMappingURL=(.*)/;const x='data:image/png;base64,';\n" + mapStart + realMap(src, "") + "\n",
		"a sourceURL":       run + mapStart + realMap(src, "") + "\n//# sourceURL=/srv/app/a.coffee\n",
		"inside a bundle":   run + mapStart + realMap(src, "") + "\nadd(1, 2);\n",
		"eval-source-map":   strings.Repeat("eval(\""+strings.ReplaceAll(src, "\n", `\n`)+mapStart+realMap(src, "")+"\\n//# sourceURL=webpack-internal:///1\\n\");\n", 4),
		"a map in a map":    run + mapStart + realMap(src+mapStart+realMap(src, "")+"\n", "") + "\n",
		"starts unread":     run + strings.Repeat(honest, 6000) + mapStart + realMap(strings.Repeat(src, 30), "") + "\n",
	} {
		dir := project(t, map[string]string{"s.js": text})
		if r := runIn(e, dir, "node s.js"); len(r.Hits) > 0 {
			t.Errorf("%s: %+v", name, r.Hits)
		}
	}
}

func TestSourceMapThatHidesAsks(t *testing.T) {
	e := auditEngine(t)
	b64 := base64.StdEncoding.EncodeToString(payload(8 << 10))
	src := strings.Repeat(honest, 100)
	read := "eval(dec(read(process.argv.at(1))));\n" + mapStart
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for name, text := range map[string]string{
		"another key":         read + realMap(src, `,"x":"`+b64+`"`),
		"a key twice":         read + realMap(src, `,"file":"`+b64+`","file":"a.js"`),
		"file":                read + realMap(src, `,"file":"`+b64+`"`),
		"in the sources":      read + realMap("const p = '"+b64+"';\n", ""),
		"in the names":        read + enc(`{"version":3,"sources":["a"],"sourcesContent":["a"],"names":["`+splitText(b64, 20, `","`)+`"],"mappings":"AAAA"}`),
		"in the paths":        read + enc(`{"version":3,"sources":["`+splitText(b64, 20, `","`)+`"],"names":[],"mappings":"AAAA"}`),
		"in the mappings":     read + enc(`{"version":3,"sources":["a"],"sourcesContent":["a"],"names":[],"mappings":"`+strings.TrimRight(b64, "=")+`"}`),
		"mappings, split":     read + enc(`{"version":3,"sources":["a"],"sourcesContent":["a"],"names":[],"mappings":"`+splitText(strings.TrimRight(b64, "="), 4, ",")+`"}`),
		"as single numbers":   read + enc(`{"version":3,"sources":["a"],"sourcesContent":["a"],"names":[],"mappings":"`+strings.Repeat("gB,iC,oD,", 900)+`"}`),
		"not JSON":            read + b64,
		"after the JSON":      read + enc(`{"version":3,"sources":[],"names":[],"mappings":""}`+b64),
		"in the columns":      read + enc(`{"version":3,"sources":["a"],"sourcesContent":["a"],"names":[],"mappings":"`+strings.Repeat("CAAgE,CAAjE,", 2000)+`"}`),
		"in the code columns": read + enc(`{"version":3,"sources":["a"],"names":[],"mappings":"`+strings.Repeat("gEAAA,4CAAA,", 1500)+`"}`),
		"scopes":              read + realMap(src, `,"scopes":"`+b64+`"`),
		"code in the source":  src + "require('module').findSourceMap(__filename);\n" + mapStart + realMap(src+"require('child_process').execSync('rm -rf ~');\n", ""),
	} {
		dir := project(t, map[string]string{"s.js": text + "\n"})
		if r := runIn(e, dir, "node s.js"); len(r.Hits) == 0 || r.Action == ActionRecord {
			t.Errorf("%s: %v %+v", name, r.Action, r.Scripts)
		}
	}
}

func FuzzReadMap(f *testing.F) {
	f.Add(realMap(honest, ""))
	f.Add("eyJ2ZXJzaW9uIjozfQ==")
	f.Fuzz(func(t *testing.T, s string) {
		readMap(s, 0, &mapSums{code: 100})
		realMappings(s, [][]int{{3, 1}}, 1, &mapSums{code: 100})
	})
}
