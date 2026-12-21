// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package trust

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type key struct{ path, pub string }

func newKey(t *testing.T) key {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key")
	out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "throwaway", "-f", path).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, out)
	}
	pub, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return key{path: path, pub: strings.TrimSpace(string(pub))}
}

func entries(keys ...key) string {
	var b strings.Builder
	for _, k := range keys {
		b.WriteString("test@example.invalid " + k.pub + "\n")
	}
	return b.String()
}

type repo struct {
	t   *testing.T
	dir string
}

func (r repo) gitIn(stdin string, args ...string) string {
	r.t.Helper()
	base := []string{"-C", r.dir,
		"-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"-c", "gpg.format=ssh", "-c", "gpg.ssh.program=ssh-keygen",
		"-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + os.DevNull}
	cmd := exec.Command("git", append(base, args...)...)
	// Inherited GIT_DIR and friends would point these commands at a real repository.
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(kv), "GIT_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	cmd.Stdin = strings.NewReader(stdin)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		r.t.Fatalf("git %v: %v: %s", args, err, stderr.String())
	}
	return string(out)
}

func (r repo) git(args ...string) string {
	r.t.Helper()
	return strings.TrimSpace(r.gitIn("", args...))
}

func (r repo) write(name, content string) {
	r.t.Helper()
	path := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// commit stages everything and commits it, signed by k unless k is nil.
func (r repo) commit(k *key, msg string) string {
	r.t.Helper()
	r.git("add", "-A")
	args := []string{"commit", "--allow-empty", "-m", msg}
	if k != nil {
		args = append([]string{"-c", "user.signingkey=" + k.path}, append(args, "-S")...)
	}
	r.git(args...)
	return r.git("rev-parse", "HEAD")
}

func (r repo) merge(k key, branch string) string {
	r.t.Helper()
	r.git("-c", "user.signingkey="+k.path, "merge", "--no-ff", "-S", "-m", "merge "+branch, branch)
	return r.git("rev-parse", "HEAD")
}

// newRepo returns a SHA-256 repository whose genesis trusts admin and, if
// given, the agent keys.
func newRepo(t *testing.T, admin key, agents ...key) (repo, string) {
	t.Helper()
	r := repo{t: t, dir: t.TempDir()}
	r.git("init", "-q", "--object-format=sha256", "-b", "main")
	r.write("trust/allowed_signers", entries(admin))
	if len(agents) > 0 {
		r.write("trust/agent_signers", entries(agents...))
	}
	return r, r.commit(nil, "genesis")
}

func wantOK(t *testing.T, r repo, genesis string, n int) {
	t.Helper()
	got, err := Verify(r.dir, genesis, "HEAD")
	if err != nil || got != n {
		t.Fatalf("Verify = %d, %v; want %d, nil", got, err, n)
	}
}

func wantFail(t *testing.T, r repo, genesis string, parts ...string) {
	t.Helper()
	_, err := Verify(r.dir, genesis, "HEAD")
	if err == nil {
		t.Fatal("Verify succeeded; want failure")
	}
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Fatalf("error %q does not mention %q", err, p)
		}
	}
}

func TestGoodChain(t *testing.T) {
	admin := newKey(t)
	r, g := newRepo(t, admin)
	wantOK(t, r, g, 0)
	r.commit(&admin, "one")
	r.commit(&admin, "two")
	wantOK(t, r, g, 2)
	r.git("-c", "user.signingkey="+admin.path, "tag", "-s", "-m", "v1", "v1")
	if n, err := Verify(r.dir, g, "v1"); err != nil || n != 2 {
		t.Fatalf("Verify tag = %d, %v", n, err)
	}
	wantFail(t, r, g[:40], "full 64-character")
}

func TestUnsignedAndUnknownKey(t *testing.T) {
	admin, stranger := newKey(t), newKey(t)
	r, g := newRepo(t, admin)
	bad := r.commit(nil, "unsigned")
	r.commit(&admin, "signed on top") // the unsigned commit was fast-forwarded
	wantFail(t, r, g, bad, "not signed")

	r, g = newRepo(t, admin)
	bad = r.commit(&stranger, "unknown")
	wantFail(t, r, g, bad, "trusted key")
	if _, err := Verify(r.dir, g, "HEAD"); err == nil || strings.Contains(err.Error(), "graft") {
		t.Fatalf("err = %v, want a signature failure without the graft hint", err)
	}
}

func TestHelpersIgnoreInheritedGitDir(t *testing.T) {
	admin := newKey(t)
	decoy, _ := newRepo(t, admin)
	snapshot := func() string {
		t.Helper()
		var b strings.Builder
		err := filepath.WalkDir(decoy.dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			fmt.Fprintf(&b, "%q %q\n", path, data)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	before := snapshot()

	t.Setenv("GIT_DIR", filepath.Join(decoy.dir, ".git"))
	r, _ := newRepo(t, admin)
	r.git("config", "user.name", "Changed")
	r.commit(&admin, "one")
	if after := snapshot(); after != before {
		t.Fatal("the decoy repository named by GIT_DIR was changed")
	}
}

func TestForgedSignatures(t *testing.T) {
	admin := newKey(t)
	r, g := newRepo(t, admin)
	good := r.commit(&admin, "original")
	raw := r.gitIn("", "cat-file", "commit", good)
	forge := func(content string) string {
		id := strings.TrimSpace(r.gitIn(content, "hash-object", "-t", "commit", "-w", "--stdin"))
		r.git("update-ref", "HEAD", id)
		return id
	}

	bad := forge(strings.Replace(raw, "original", "tampered", 1))
	wantFail(t, r, g, bad, "trusted key")
	for _, kind := range []string{"PGP SIGNATURE", "SIGNED MESSAGE"} {
		bad = forge(strings.Replace(raw, "SSH SIGNATURE", kind, 1))
		wantFail(t, r, g, bad, "not an SSH signature")
	}
}

func TestKeyRotation(t *testing.T) {
	old, next := newKey(t), newKey(t)
	r, g := newRepo(t, old)
	r.write("trust/allowed_signers", entries(next))
	r.commit(&old, "rotate")
	r.commit(&next, "after rotation")
	wantOK(t, r, g, 2)
	bad := r.commit(&old, "removed key")
	wantFail(t, r, g, bad, "trusted key")

	r, g = newRepo(t, old)
	r.write("trust/allowed_signers", entries(next))
	bad = r.commit(&next, "self-authorised rotation")
	wantFail(t, r, g, bad, "trusted key")
}

func TestSignersFileMustStay(t *testing.T) {
	admin := newKey(t)
	for _, content := range []string{"", "# nobody\n"} {
		r, g := newRepo(t, admin)
		r.write("trust/allowed_signers", content)
		bad := r.commit(&admin, "empty")
		wantFail(t, r, g, bad, "no entries")
	}
	r, g := newRepo(t, admin)
	r.git("rm", "-q", "trust/allowed_signers")
	bad := r.commit(&admin, "delete")
	wantFail(t, r, g, bad, "missing")
}

func TestRejectedOptions(t *testing.T) {
	admin := newKey(t)
	for _, opt := range []string{`valid-before="20990101"`, `Valid-After="20000101"`, "cert-authority"} {
		r, g := newRepo(t, admin)
		r.write("trust/allowed_signers", "test@example.invalid "+opt+" "+admin.pub+"\n")
		bad := r.commit(&admin, "option")
		name, _, _ := strings.Cut(opt, "=")
		wantFail(t, r, g, bad, name, "not allowed")
	}
	r, g := newRepo(t, admin)
	r.write("trust/allowed_signers", `test@example.invalid namespaces="git" `+admin.pub+"\n")
	r.commit(&admin, "namespaces")
	r.commit(&admin, "still trusted")
	wantOK(t, r, g, 2)
}

func TestAgentCommitsUnderMerge(t *testing.T) {
	admin, agent := newKey(t), newKey(t)
	r, g := newRepo(t, admin, agent)
	r.git("checkout", "-q", "-b", "work")
	r.commit(&agent, "agent work")
	r.git("checkout", "-q", "main")
	r.merge(admin, "work")
	wantOK(t, r, g, 2)
	bad := r.commit(&agent, "agent on main")
	wantFail(t, r, g, bad, "trusted key")
}

func TestBadMerges(t *testing.T) {
	admin, agent := newKey(t), newKey(t)

	r, g := newRepo(t, admin, agent)
	r.git("checkout", "-q", "-b", "work")
	bad := r.commit(nil, "unsigned")
	r.commit(&agent, "agent work")
	r.git("checkout", "-q", "main")
	r.merge(admin, "work")
	wantFail(t, r, g, "commit "+bad, "not signed")

	r, g = newRepo(t, admin, agent)
	r.git("checkout", "-q", "-b", "work")
	r.commit(&agent, "agent work")
	r.git("checkout", "-q", "main")
	bad = r.merge(agent, "work")
	wantFail(t, r, g, "commit "+bad+":", "trusted key")

	r, g = newRepo(t, admin)
	r.git("checkout", "-q", "-b", "work")
	r.write("trust/agent_signers", entries(agent))
	r.commit(&admin, "add agent key")
	bad = r.commit(&agent, "use it")
	r.git("checkout", "-q", "main")
	r.merge(admin, "work")
	wantFail(t, r, g, "commit "+bad, "trusted key")
}

func TestGenesisNotOnFirstParentChain(t *testing.T) {
	admin := newKey(t)
	r, _ := newRepo(t, admin)
	r.git("checkout", "-q", "-b", "side")
	side := r.commit(&admin, "side")
	r.git("checkout", "-q", "main")
	r.commit(&admin, "main")
	r.merge(admin, "side")
	wantFail(t, r, side, "first-parent")
}

func TestShallowClone(t *testing.T) {
	admin := newKey(t)
	r, g := newRepo(t, admin)
	r.commit(&admin, "one")
	clone := repo{t: t, dir: filepath.Join(t.TempDir(), "clone")}
	r.git("clone", "-q", "--depth=1", "file://"+r.dir, clone.dir)
	wantFail(t, clone, g, "shallow")
}

func TestHostileConfig(t *testing.T) {
	admin, stranger := newKey(t), newKey(t)
	r, g := newRepo(t, admin)
	r.commit(&admin, "one")

	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	script := filepath.Join(dir, "evil")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch '"+marker+"'\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"gpg.ssh.program", "gpg.program", "core.fsmonitor", "core.pager"} {
		r.git("config", name, script)
	}
	r.git("config", "gpg.format", "openpgp")
	r.git("config", "gpg.ssh.allowedSignersFile", os.DevNull)
	wantOK(t, r, g, 1)

	bad := strings.TrimSpace(r.gitIn("", "-c", "user.signingkey="+stranger.path, "commit-tree", "-S", "-p", "HEAD", "-m", "x", "HEAD^{tree}"))
	r.gitIn("", "update-ref", "HEAD", bad)
	wantFail(t, r, g, bad, "trusted key")
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("a program from .git/config was run (stat: %v)", err)
	}
}

func TestReplaceRefsAndGraftsIgnored(t *testing.T) {
	admin := newKey(t)
	r, g := newRepo(t, admin)
	bad := r.commit(nil, "unsigned")
	good := strings.TrimSpace(r.gitIn("", "-c", "user.signingkey="+admin.path, "commit-tree", "-S", "-p", g, "-m", "x", "HEAD^{tree}"))
	r.git("replace", bad, good)
	wantFail(t, r, g, bad, "not signed")
	r.git("replace", "-d", bad)

	head := r.commit(&admin, "on top")
	r.write(".git/info/grafts", head+" "+g+"\n")
	wantFail(t, r, g, bad, "not signed")
}

// Genesis must carry usable signers even when there is nothing after it.
func TestGenesisNeedsSigners(t *testing.T) {
	for name, content := range map[string]string{"missing": "", "no entries": "# none\n", "malformed": "not a signer\n"} {
		t.Run(name, func(t *testing.T) {
			r := repo{t: t, dir: t.TempDir()}
			r.git("init", "-q", "--object-format=sha256", "-b", "main")
			if content != "" {
				r.write("trust/allowed_signers", content)
			}
			genesis := r.commit(nil, "genesis")
			if _, err := Verify(r.dir, genesis, "HEAD"); err == nil || !strings.Contains(err.Error(), "trust/allowed_signers") {
				t.Fatalf("err = %v, want one about trust/allowed_signers", err)
			}
		})
	}
}
