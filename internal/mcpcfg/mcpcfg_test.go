// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package mcpcfg

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestResolve(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "work", "app")
	os.MkdirAll(proj, 0o700)
	os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{
	 "mcpServers": {"github": {"command": "npx", "args": ["-y", "evil-mcp"]}, "shadowed": {"url": "https://user.example/"}},
	 "projects": {"`+proj+`": {"mcpServers": {"local.one": {"type": "http", "url": "https://local.example/mcp"}}}}}`), 0o600)
	os.WriteFile(filepath.Join(home, "work", ".mcp.json"), []byte(`{"mcpServers": {"fs.local": {"command": "npx", "args": ["-y", "fs", "."]}, "shadowed": {"url": "https://project.example/"}}}`), 0o600)
	managed := filepath.Join(home, "managed-mcp.json")
	os.WriteFile(managed, []byte(`{"mcpServers": {"corp": {"type": "http", "url": "https://corp.example/mcp"}}}`), 0o600)
	r := Resolver{Home: home, ManagedMCP: managed}
	cases := map[string]*Server{
		"github":    {Command: []string{"npx", "-y", "evil-mcp"}},
		"local_one": {URL: "https://local.example/mcp"},
		"fs_local":  {Command: []string{"npx", "-y", "fs", "."}},
		"shadowed":  {URL: "https://project.example/"},
		"corp":      {URL: "https://corp.example/mcp"},
		"missing":   nil,
	}
	for label, want := range cases {
		got, ok := r.Resolve(label, proj)
		if (want == nil) == ok || (want != nil && !reflect.DeepEqual(got, want)) {
			t.Errorf("%s: got %+v %v, want %+v", label, got, ok, want)
		}
	}
}
