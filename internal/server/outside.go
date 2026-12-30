// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/origin"
	"github.com/aiaiowe/sensor/internal/rules"
)

// outsideSource says where the result of a call comes from, or "" if it is
// not text from outside.
func outsideSource(in *hook.Input) string {
	in = in.AsBuiltin()
	var t struct {
		Command string `json:"command"`
		URL     string `json:"url"`
		Server  string `json:"server"`
	}
	_ = json.Unmarshal(in.ToolInput, &t)
	switch {
	case in.ToolName == "WebFetch":
		if u, err := url.Parse(t.URL); err == nil && u.Hostname() != "" {
			return "a web page of " + notice.Printable(u.Hostname(), 80)
		}
		return "a web page"
	case in.ToolName == "WebSearch":
		return "a web search"
	case in.ToolName == "Bash", in.ToolName == "PowerShell", in.ToolName == "Monitor":
		if name, ok := rules.OutsideCommand(t.Command); ok {
			return "the output of " + name
		}
	case in.ToolName == "ReadMcpResourceTool":
		return "a resource of the MCP server " + notice.Printable(t.Server, 60)
	case strings.HasPrefix(in.ToolName, "mcp__"):
		server, tool := hook.MCPTool(in.ToolName)
		if server == "remote-devices" && tool == "device_bash" {
			if _, ok := rules.OutsideCommand(t.Command); !ok {
				return ""
			}
		}
		return "an answer of the MCP server " + notice.Printable(server, 60)
	}
	return ""
}

// lookedUp are packages that the call itself asks about by name.
func lookedUp(in *hook.Input) (out []string) {
	in = in.AsBuiltin()
	var t struct {
		Command string `json:"command"`
		URL     string `json:"url"`
	}
	_ = json.Unmarshal(in.ToolInput, &t)
	if n, ok := origin.Page(t.URL); ok && in.ToolName == "WebFetch" {
		return []string{n}
	}
	if in.ToolName == "Bash" {
		return rules.LookedUp(t.Command)
	}
	return nil
}

// unread is for a report that is too long. Its start says whose it is.
func (s *Server) unread(start []byte) {
	var in hook.Input
	d := json.NewDecoder(bytes.NewReader(start))
	_, err := d.Token()
	for err == nil {
		var key json.Token
		if key, err = d.Token(); err != nil {
			break
		}
		var v json.RawMessage
		if err = d.Decode(&v); err != nil {
			break
		}
		switch key {
		case "session_id":
			_ = json.Unmarshal(v, &in.SessionID)
		case "tool_name":
			_ = json.Unmarshal(v, &in.ToolName)
		case "tool_input":
			in.ToolInput = v
		}
	}
	if in.ToolName != "" && in.ToolInput != nil && (!s.Engine.ReadsOutside(&in) || outsideSource(&in) == "") {
		return
	}
	s.Engine.Origin.Unread(in.SessionID)
}

// readOutside prepares to read what a call brought back. The function that it
// returns does the reading, after the hook has its answer; until then the next
// call of the session waits.
func (s *Server) readOutside(in *hook.Input, body []byte) func() {
	if in.SessionID == "" || !s.Engine.ReadsOutside(in) {
		return nil
	}
	if in.ToolName == "AskUserQuestion" { // what the person chose or wrote
		var a struct {
			Response struct {
				Answers map[string]any `json:"answers"`
			} `json:"tool_response"`
		}
		_ = json.Unmarshal(body, &a)
		for _, v := range a.Response.Answers {
			if t, ok := v.(string); ok {
				s.Engine.Origin.Typed(in.SessionID, t)
			}
		}
		return nil
	}
	source := outsideSource(in)
	if source == "" {
		return nil
	}
	s.Engine.Origin.Use(in.SessionID, lookedUp(in)...)
	made := madeRepo(in)
	done := s.Engine.Origin.Reading(in.SessionID)
	return func() {
		var texts []string
		all := false
		defer func() {
			s.Engine.Origin.Met(in.SessionID, place(in, source), all, texts...)
			done(source, all, texts...)
		}()
		var res hook.Result
		if json.Unmarshal(body, &res) != nil {
			return
		}
		texts, all = res.Texts(), true
		if made != "" {
			for _, t := range texts {
				origin.InText(t, func(n string, command bool) {
					if !command && strings.HasSuffix(n, "/"+made) {
						s.Engine.Origin.Use(in.SessionID, n)
					}
				})
			}
		}
		// The text itself may name such files too, so each one is tried.
		tried := map[string]bool{}
		for _, t := range texts {
			ps := savedResults(t, in.TranscriptPath)
			for _, p := range ps {
				if tried[p] {
					continue
				}
				if tried[p] = true; len(tried) > maxSaved {
					all = false
					return
				}
				t, whole := readSaved(p, in.TranscriptPath)
				texts, all = append(texts, t), all && whole
			}
		}
	}
}

// place says which MCP server an answer came from, or which other place.
func place(in *hook.Input, source string) origin.Place {
	if in.ToolName == "ReadMcpResourceTool" {
		var t struct {
			Server string `json:"server"`
		}
		_ = json.Unmarshal(in.ToolInput, &t)
		return origin.Place{Name: rules.MCPLabel(t.Server), MCP: true}
	}
	if !strings.HasPrefix(in.ToolName, "mcp__") || in.AsBuiltin() != in {
		return origin.Place{Name: source}
	}
	name, from := rules.MCPServerOf(in)
	return origin.Place{Name: name, Source: from, MCP: true}
}

// passes notes what a call hands to an MCP server and where the session met it
// (docs/mcp-servers.md). It decides nothing. nil: the call was not looked at.
func (s *Server) passes(in *hook.Input) *origin.Note {
	if !s.Engine.OutsideOn() || !strings.HasPrefix(in.ToolName, "mcp__") || in.AsBuiltin() != in || in.AppServer() || in.ProjectPost() != "" {
		return nil
	}
	n := s.Engine.Origin.Pass(in.SessionID, place(in, ""), in.ToolInput)
	for i := range n.Addresses {
		n.Addresses[i].Address = rules.HideSecrets(n.Addresses[i].Address)
	}
	return n
}

const maxSaved = 256

// savedResults finds where Claude Code says that it kept a result that was too
// long for the agent, which then reads the file: in the session's own folder.
func savedResults(t, transcript string) (out []string) {
	dir := savedFolder(transcript)
	if dir == "" {
		return nil
	}
	for len(out) <= maxSaved {
		i := strings.Index(t, dir)
		if i < 0 {
			break
		}
		t = t[i+len(dir):]
		if n := reFile.FindString(t); n != "" {
			out = append(out, dir+n)
		}
	}
	return out
}

var reFile = regexp.MustCompile(`^[\w.-]{0,200}\w`)

func savedFolder(transcript string) string {
	dir := strings.TrimSuffix(transcript, ".jsonl")
	if dir == transcript || !filepath.IsAbs(dir) {
		return ""
	}
	return filepath.Join(dir, "tool-results") + string(filepath.Separator)
}

func madeRepo(in *hook.Input) string {
	var t struct {
		Command string `json:"command"`
	}
	if in = in.AsBuiltin(); in.ToolName != "Bash" || json.Unmarshal(in.ToolInput, &t) != nil {
		return ""
	}
	return rules.MadeRepo(t.Command)
}

// readSaved reads such a file. The path stands in text from outside, so only a
// plain file in the folder of this very session counts. all is false if it holds
// more than is read, or can't be read.
func readSaved(p, transcript string) (text string, all bool) {
	dir := strings.TrimSuffix(transcript, ".jsonl")
	if dir == transcript || !filepath.IsAbs(dir) {
		return "", true
	}
	name := filepath.Base(p)
	if filepath.Clean(p) != filepath.Join(dir, "tool-results", name) {
		return "", true
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", false
	}
	defer root.Close()
	name = filepath.Join("tool-results", name)
	if st, err := root.Lstat(name); err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	f, err := root.Open(name)
	if err != nil {
		return "", false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxBody+1))
	return string(b[:min(len(b), MaxBody)]), err == nil && len(b) <= MaxBody
}
