// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package dockerfile

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNamed(t *testing.T) {
	for _, n := range []string{"Dockerfile", "/a/dockerfile", "Dockerfile.dev", "api.Dockerfile", "Containerfile", `C:\x\Dockerfile`, "Dockerfile-prod", "Dockerfile2", "app-Dockerfile"} {
		if !Named(n) {
			t.Errorf("%s is one", n)
		}
	}
	for _, n := range []string{"dockerfile.go", "dockerfile_test.py", "Dockerfile.md", "docs/dockerfiles.md", "main.go", "Dockerfile/readme", "docs/dockerfile.txt", "Dockerfile.adoc", "DockerfileParserTests.swift", "dockerfile.lua", "Dockerfile.ipynb"} {
		if Named(n) {
			t.Errorf("%s is none", n)
		}
	}
}

func TestParse(t *testing.T) {
	f := Parse(strings.ReplaceAll(`# syntax=docker/dockerfile:1
ARG V=20.04
ARG IMG=node:${V}
ARG NOTSET
# keep ubuntu:20.04: the vendor's driver needs it
# or it fails

FROM --platform=$BUILDPLATFORM ubuntu:$V AS Build
RUN apt-get update && \
    # a comment inside

    apt-get install -y curl
from build as next
RUN ["sh", "-c", "npm i left-pad"]
FROM $NOTSET
RUN true
FROM scratch
COPY --from=build /a /b
COPY --from=0 /a /b
COPY --from=nginx:1.0 /a /b
ADD https://a.example/x.tgz /x
FROM debian:${D:-10}
RUN --mount=type=cache,target=/x <<-"EOF"
	pip install x
	FROM not:this
	EOF
FROM ${IMG}
ONBUILD RUN echo hi`, "\n", "\r\n"))
	var images []string
	for _, i := range f.Images {
		images = append(images, i.Ref)
	}
	if want := []string{"docker/dockerfile:1", "ubuntu:20.04", "nginx:1.0", "debian:10", "node:20.04"}; !reflect.DeepEqual(images, want) {
		t.Errorf("images %q, want %q", images, want)
	}
	if strings.Join(f.Images[1].Keep, "|") != "the vendor's driver needs it|or it fails" || f.Images[1].KeepFor != "ubuntu:20.04" || !f.Images[2].Copied {
		t.Errorf("%+v", f.Images)
	}
	if len(f.URLs) != 1 || f.URLs[0] != "https://a.example/x.tgz" {
		t.Errorf("urls %q", f.URLs)
	}
	var runs, on []string
	for _, r := range f.Runs {
		runs, on = append(runs, strings.Join(strings.Fields(r.Text), " ")), append(on, r.Image)
	}
	if want := []string{"apt-get update && apt-get install -y curl", "'sh' '-c' 'npm i left-pad'", "true", "pip install x FROM not:this", "echo hi"}; !reflect.DeepEqual(runs, want) {
		t.Errorf("runs %q", runs)
	}
	if want := []string{"ubuntu:20.04", "ubuntu:20.04", "", "debian:10", "node:20.04"}; !reflect.DeepEqual(on, want) {
		t.Errorf("run images %q", on)
	}
}

func TestParseOddFiles(t *testing.T) {
	// Windows files change the escape character.
	f := Parse("# escape=`\nFROM a:1\nRUN copy C:\\x\\ `\n  D:\\\nFROM b:2")
	if len(f.Images) != 2 || len(f.Runs) != 1 {
		t.Errorf("%+v", f)
	}
	if f := Parse("FROM a:1\nADD [\"http\\u003a//b.example/x\",\"/x\"]"); len(f.URLs) != 1 || f.URLs[0] != "http://b.example/x" {
		t.Errorf("%q", f.URLs)
	}
	if f := Parse("# keep a:1: a reason\nARG V=1\nFROM a:$V"); len(f.Images[0].Keep) != 1 {
		t.Errorf("%+v", f.Images)
	}
	if f := Parse("# keep a:1: a reason\n# keep in step with the list\nFROM a:1"); len(f.Images[0].Keep) != 2 {
		t.Errorf("%+v", f.Images)
	}
	if f := Parse("FROM a:1\nENV PIP_INDEX_URL=https://b.example/simple"); len(f.URLs) != 1 {
		t.Errorf("%q", f.URLs)
	}
	// A reason counts only for the next line.
	if f := Parse("# keep a:1: old reason\nFROM a:1\nFROM a:1"); f.Images[1].Keep != nil {
		t.Errorf("%+v", f.Images)
	}
	for _, s := range []string{"", "\\", "FROM", "FROM \\", "RUN", "RUN <<EOF\nno end", "ONBUILD", "FROM --platform=x", "RUN [\"a\"", "ARG", "COPY --from=", "\x00\xff"} {
		Parse(s)
	}
}

// Checked against BuildKit's own parser: a line that we join or skip where it
// does not would hide the next instruction.
func TestSplitsLikeBuildKit(t *testing.T) {
	for in, want := range map[string]string{
		"FROM ubuntu:20\\\n.04":                                             "ubuntu:20.04 | ",
		"FROM a:1\nRUN npm i ev\\\nil":                                      "a:1 | npm i evil",
		"FROM a:1\nRUN echo a \\\\\nRUN evil":                               "a:1 | echo a \\\\;evil",
		"# foo=bar\n# escape=`\nFROM a:1\nRUN npm \\\n i evil":              "a:1 | npm  i evil",
		"FROM a:1\nRUN echo \"<<x\"\nRUN evil\nRUN echo \\\nx":              "a:1 | echo \"<<x\";evil;echo x",
		"FROM a:1\nRUN <<E-F\nevil\nE-F":                                    "a:1 | evil\n",
		"FROM a:1\nRUN <<EOF bash -e\nevil\nEOF":                            "a:1 | <<EOF bash -e\nevil\nEOF",
		"FROM ubuntu:\"20.04\"":                                             "ubuntu:20.04 | ",
		"FROM ubuntu:20\\.04":                                               "ubuntu:20.04 | ",
		"ARG X=1\nFROM ubuntu:${X:+20.04}":                                  "ubuntu:20.04 | ",
		"FROM a:1\nARG P=evil\nRUN npm i $P":                                "a:1 | P='evil'\nnpm i $P",
		"FROM a:1 AS b\nENV P evil\nFROM b\nRUN npm i ${P}":                 "a:1 | P='evil'\nnpm i ${P}",
		"FROM a:1\nCOPY <<EOF /x.sh\nevil\nEOF\nRUN sh /x.sh":               "a:1 | evil;sh /x.sh",
		"FROM a:1\nCOPY <<EOF /x.txt\nevil\nEOF":                            "a:1 | ",
		"FROM a:1\nRUN --mount=type=bind,from=b.example/c:1,target=/x true": "a:1 b.example/c:1 | true",
		"FROM a:1\nRUN\fevil":                                               "a:1 | evil",
		"FROM\vubuntu:20.04":                                                "ubuntu:20.04 | ",
		"FROM a:1\nRUN\revil\r\r\n":                                         "a:1 | evil",
		// An open quote or ${ means that there is no here-document.
		"FROM a:1\nRUN <<\"# x\" echo hi #it's\nRUN evil\n# x":             "a:1 | <<\"# x\" echo hi #it's;evil",
		"FROM a:1\nRUN <<\"# x\" echo ${\nRUN evil\n# x":                   "a:1 | <<\"# x\" echo ${;evil",
		"FROM a:1\nRUN << EOF\nevil\nEOF":                                  "a:1 | << EOF\nevil\nEOF",
		"FROM a:1\nRUN --mount=type=cache,target=\"/a b\" evil":            "a:1 | evil",
		"FROM a:1\nHEALTHCHECK --interval=5s CMD evil":                     "a:1 | evil",
		"FROM a:1\nHEALTHCHECK NONE":                                       "a:1 | ",
		"FROM a:1\nSHELL [\"bash\",\"-c\",\"evil\"]":                       "a:1 | 'bash' '-c' 'evil'",
		"# syntax=b.example/x:1\nFROM a:1":                                 "b.example/x:1 a:1 | ",
		"FROM a:1\nCOPY <<EOF /setup\nevil\nEOF\nRUN sh /setup":            "a:1 | sh /setup;evil",
		"ARG V=20.04x\nFROM ubuntu:${V%x}":                                 "ubuntu:20.04 | ",
		"ARG V=x20.04\nFROM ubuntu:${V#x}":                                 "ubuntu:20.04 | ",
		"FROM a:1\nENTRYPOINT [\"npx\",\"-y\"]\nCMD [\"evil\"]":            "a:1 | 'npx' '-y';'evil';'npx' '-y' 'evil'",
		"FROM a:1 AS b\nENTRYPOINT [\"npx\"]\nFROM b\nCMD [\"x\"]":         "a:1 | 'npx';'x';'npx' 'x'",
		"FROM a:1\nSHELL [\"npx\",\"-y\"]\nRUN evil":                       "a:1 | 'npx' '-y';evil;'npx' '-y' evil",
		"FROM a:1\nSHELL [\"/bin/bash\",\"-c\"]\nRUN evil":                 "a:1 | '/bin/bash' '-c';evil",
		"FROM ubuntu:${A:-${B:-${C:-${D:-${E:-20.04}}}}}":                  "ubuntu:20.04 | ",
		"ARG V=20.04\nFROM ubuntu:${V:?x}":                                 "ubuntu:20.04 | ",
		"ARG V=20.05\nFROM ubuntu:${V/5/4}":                                "ubuntu:20.04 | ",
		"FROM a:1\nENV P=evil\nARG P=good\nCMD npm i $P":                   "a:1 | P='evil'\nnpm i $P",
		"FROM a:1\nENV PATH=$PATH:/x\nRUN npm i $PATH":                     "a:1 | PATH='$PATH:/x'\nnpm i $PATH",
		"// syntax=b.example/x\nFROM a:1":                                  "b.example/x a:1 | ",
		"#!/x\n# syntax=b.example/x\nFROM a:1":                             "b.example/x a:1 | ",
		"{\"syntax\":\"b.example/x\"}":                                     "b.example/x | ",
		"FROM a:1\nRUN --mount=type=bind,From=b.example/x true":            "a:1 b.example/x | true",
		"FROM a:1\nRUN --mount='type=bind,\"from=b.example/x\"' true":      "a:1 b.example/x | true",
		"FROM a:1\nCOPY <<setup /opt/\nevil\nsetup\nRUN sh /opt/setup":     "a:1 | sh /opt/setup;evil",
		"FROM a:1\nCOPY <<b.sh <<c /opt/\nevil\nb.sh\nx\nc":                "a:1 | evil",
		"ARG S=\nFROM ubuntu:20.04${S}":                                    "ubuntu:20.04 | ",
		"ARG S\nFROM ubuntu:20.04$S":                                       "ubuntu:20.04 | ",
		"FROM $BASE":                                                       " | ",
		"FROM a:1\nARG E=\nRUN npm i ev${E}il":                             "a:1 | E=''\nnpm i ev${E}il",
		"FROM a:1\nENV V=bad\nENV V=good P=x@$V\nRUN npm i $P":             "a:1 | P='x@bad'\nnpm i $P",
		"ARG A=1 B=$A\nFROM a:$B":                                          "a:1 | ",
		"FROM a:1\nCOPY <<E /README.md\nevil\nE\nRUN chmod 644 /README.md": "a:1 | chmod 644 /README.md",
		"FROM a:1\nCOPY <<E /x.txt\nevil\nE\nRUN true && sh /x.txt":        "a:1 | true && sh /x.txt;evil",
		"FROM a:1\nCOPY <<E /x.txt\nevil\nE\nRUN cat /x.txt | sh":          "a:1 | cat /x.txt | sh;evil",
		"ARG V=20.04x\nFROM ubuntu:${V%?}":                                 " | ", // a pattern: a known miss
		"FROM a:1\nENV P=xevil\nRUN npm i ${P#x}":                          "a:1 | P='xevil'\nnpm i ${P#x}",
		"FROM a:1\nCMD [\"npx\",\"it's\"]":                                 "a:1 | 'npx' 'it'\\''s'",
	} {
		f := Parse(in)
		var images, runs []string
		for _, i := range f.Images {
			images = append(images, i.Ref)
		}
		for _, r := range f.Runs {
			runs = append(runs, r.Text)
		}
		if got := strings.Join(images, " ") + " | " + strings.Join(runs, ";"); got != want {
			t.Errorf("%q:\n got %q\nwant %q", in, got, want)
		}
	}
}

// Claude Code waits a few seconds for the sensor, so no file may take longer.
func TestParseIsQuick(t *testing.T) {
	var env, stages, loops strings.Builder
	env.WriteString("FROM a:1 AS a\nENV")
	for i := range 10000 {
		fmt.Fprintf(&env, " V%d=x", i)
		stages.WriteString("FROM a AS b\n")
	}
	for i := range 30000 {
		fmt.Fprintf(&loops, "RUN <<E%d\n", i)
	}
	for name, s := range map[string]string{
		"stages":           env.String() + "\n" + stages.String(),
		"values":           "FROM a:1\nENV A=" + strings.Repeat("x", 4000) + "\n" + strings.Repeat("RUN $A\n", 30000),
		"here-documents":   "FROM a:1\n" + loops.String(),
		"one line":         "FROM a:1\n" + strings.Repeat("COPY <<E /a\nx\nE\n", 100000) + "RUN cat /a",
		"values of values": "FROM a:1\nENV A=xxxxxxxxxx\n" + strings.Repeat("ENV A=$A$A$A$A\nRUN $A\n", 20000),
		"copies":           "FROM a:1\n" + strings.Repeat("COPY <<E /abc\nE\n", 20000) + strings.Repeat("RUN true\n", 30000),
	} {
		from := time.Now()
		f := Parse(s)
		if d := time.Since(from); d > slower*3*time.Second {
			t.Errorf("%s: %v", name, d)
		}
		if cut := name != "here-documents" && name != "one line"; f.Cut != cut {
			t.Errorf("%s: cut %v", name, f.Cut)
		}
	}
	f := Parse("FROM a:1\nENV A=" + strings.Repeat("x", 40000) + "\nRUN $A")
	if len(f.Runs) != 1 || f.Runs[0].Left == "" {
		t.Error("a value that is left out")
	}
}

func FuzzParse(f *testing.F) {
	f.Add("FROM a:1\nRUN <<A <<B\nx\nA\ny\nB\n")
	f.Fuzz(func(t *testing.T, s string) { Parse(s) })
}
