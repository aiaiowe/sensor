// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package trust

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// gitEnv drops every inherited GIT_ variable and turns off user and system
// configuration, replace refs, grafts and fetching.
func gitEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(kv), "GIT_") {
			env = append(env, kv)
		}
	}
	return append(env,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_GRAFT_FILE="+os.DevNull,
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=", // no transport, so no remote helper can run
		"GIT_TERMINAL_PROMPT=0",
	)
}

func run(dir string, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("git", args...)
	cmd.Dir, cmd.Env = dir, gitEnv()
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return "", errors.New(msg)
		}
		return "", err
	}
	return strings.TrimSuffix(stdout.String(), "\n"), nil
}

// targetGit runs git against the untrusted repository. Only rev-parse may be
// used here: it reads the repository's configuration but runs nothing from it.
func targetGit(repo string, args ...string) (string, error) {
	return run("", append([]string{"--no-pager", "-C", repo}, args...)...)
}

// initRepo creates the private repository and lends it the target's objects.
func (v *verifier) initRepo(format, objects string) error {
	if strings.ContainsAny(objects, "\r\n") {
		return errors.New("repository path contains a newline")
	}
	if _, err := run(v.tmp, "init", "--quiet", "--bare", "--template=", "--object-format="+format, v.gitDir); err != nil {
		return err
	}
	info := filepath.Join(v.gitDir, "objects", "info")
	if err := os.MkdirAll(info, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(info, "alternates"), []byte(objects+"\n"), 0o600)
}

// checkSignature requires a good SSH signature on id from one of keys.
func (v *verifier) checkSignature(id string, keys []signer) error {
	c, err := v.commit(id)
	if err != nil {
		return err
	}
	if c.badSignature != "" {
		return errors.New(c.badSignature)
	}
	return v.gitVerify("verify-commit", id, keys)
}

// gitVerify runs verify-commit or verify-tag on id, accepting only keys.
func (v *verifier) gitVerify(command, id string, keys []signer) error {
	file := filepath.Join(v.tmp, "signers")
	if err := os.WriteFile(file, signersFile(keys), 0o600); err != nil {
		return err
	}
	_, err := run(v.tmp,
		"--no-pager", "--git-dir="+v.gitDir,
		"-c", "core.commitGraph=false",
		"-c", "advice.graftFileDeprecated=false", // GIT_GRAFT_FILE triggers the hint
		"-c", "gpg.ssh.program=ssh-keygen",
		"-c", "gpg.ssh.allowedSignersFile="+file,
		"-c", "gpg.openpgp.program="+os.DevNull,
		"-c", "gpg.x509.program="+os.DevNull,
		command, id)
	if err != nil {
		return fmt.Errorf("signature is not valid or not from a trusted key (%w)", err)
	}
	return nil
}
