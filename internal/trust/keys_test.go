// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package trust

import (
	"strings"
	"testing"
)

func (r repo) tag(k *key, name string) {
	r.t.Helper()
	if k == nil {
		r.git("tag", "-a", "-m", name, name)
		return
	}
	r.git("-c", "user.signingkey="+k.path, "tag", "-s", "-m", name, name)
}

func TestCompareKeys(t *testing.T) {
	root, spare, agent, stranger := newKey(t), newKey(t), newKey(t), newKey(t)

	// keys-v1 is on genesis and keys-v2 adds the spare root key.
	newRegistry := func(t *testing.T) (repo, Registry) {
		r := repo{t: t, dir: t.TempDir()}
		r.git("init", "-q", "--object-format=sha256", "-b", "main")
		r.write("trust/allowed_signers", entries(root))
		r.write("products/agent_signers", entries(agent))
		g := r.commit(&root, "genesis")
		r.tag(&root, "keys-v1")
		r.write("trust/allowed_signers", entries(root, spare))
		c := r.commit(&root, "add the spare")
		r.tag(&root, "keys-v2")
		return r, Registry{Dir: r.dir, Genesis: g, Tag: "keys-v2", Commit: c}
	}
	product := func(t *testing.T, allowed, agents string) repo {
		r, _ := newRepo(t, root)
		r.write("trust/allowed_signers", allowed)
		r.write("trust/agent_signers", agents)
		r.commit(&root, "keys")
		return r
	}
	check := func(t *testing.T, p repo, reg Registry, want string) {
		t.Helper()
		err := CompareKeys(p.dir, "HEAD", reg)
		if want == "" && err != nil {
			t.Fatal(err)
		}
		if want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("err = %v; want %q", err, want)
		}
	}

	t.Run("product", func(t *testing.T) {
		_, reg := newRegistry(t)
		both := entries(root, spare)
		for _, c := range []struct{ name, allowed, agents, want string }{
			{"same", both, entries(agent), ""},
			{"order and comments", "# note\n" + entries(spare, root), entries(agent), ""},
			{"missing root", entries(root), entries(agent), "trust/allowed_signers lacks"},
			{"extra root", both + entries(stranger), entries(agent), "trust/allowed_signers has"},
			{"agent as root", both + entries(agent), entries(agent), "trust/allowed_signers has"},
			{"missing agent", both, "", "trust/agent_signers lacks"},
			{"extra agent", both, entries(agent, stranger), "trust/agent_signers has"},
			{"wider namespaces", both, "a namespaces=\"git,file\" " + agent.pub + "\n", "trust/agent_signers has"},
		} {
			t.Run(c.name, func(t *testing.T) { check(t, product(t, c.allowed, c.agents), reg, c.want) })
		}
	})

	t.Run("registry", func(t *testing.T) {
		good := product(t, entries(root, spare), entries(agent))
		r, reg := newRegistry(t)
		first := reg.Commit

		any := reg
		any.Commit = ""
		check(t, good, any, "")

		old := any
		old.Tag = "keys-v1"
		check(t, good, old, "trust/allowed_signers has")

		moved := reg
		moved.Commit = reg.Genesis
		check(t, good, moved, "not the pinned")

		short := reg
		short.Commit = first[:40]
		check(t, good, short, "full 64-character")

		for name, want := range map[string]string{
			"light":    "not a tag",
			"unsigned": "not signed",
			"unknown":  "not from a trusted key",
			"agent":    "not from a trusted key",
			"renamed":  "different name",
			"absent":   "resolve",
		} {
			switch name {
			case "light":
				r.git("tag", name)
			case "unsigned":
				r.tag(nil, name)
			case "unknown":
				r.tag(&stranger, name)
			case "agent":
				r.tag(&agent, name)
			case "renamed":
				r.git("update-ref", "refs/tags/renamed", "refs/tags/keys-v2")
			}
			bad := any
			bad.Tag = name
			check(t, good, bad, want)
		}

		// A root key that only an unauthorised commit added cannot vouch for itself.
		r.write("trust/allowed_signers", entries(root, spare, stranger))
		r.commit(&stranger, "take over")
		r.tag(&stranger, "keys-v3")
		bad := any
		bad.Tag = "keys-v3"
		check(t, good, bad, "not from a trusted key")
	})

	t.Run("agent key inside the registry's trust directory", func(t *testing.T) {
		good := product(t, entries(root, spare), entries(agent))
		r, reg := newRegistry(t)
		r.write("trust/agent_signers", entries(agent))
		r.commit(&root, "agents")
		r.tag(&root, "keys-v3")
		reg.Tag, reg.Commit = "keys-v3", ""
		check(t, good, reg, "must not exist")
	})
}
