// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package trust verifies that every commit after a pinned genesis commit was
// signed by a key that the history itself already trusted. See docs/trust.md.
//
// The repository under test is untrusted. git reads its configuration only to
// resolve the head ref. Everything else runs in a private, empty repository
// that borrows the objects, and every object used is checked against its ID.
package trust

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	allowedFile = "allowed_signers"
	agentFile   = "agent_signers"
)

type verifier struct {
	tmp     string // private directory
	gitDir  string // empty repository inside tmp
	objects *objectReader
	commits map[string]*commit
}

// signers holds the keys listed in one commit's tree.
type signers struct {
	allowed, agent []signer
}

// Verify checks the history from genesis (exclusive) to head and returns the
// number of commits verified.
func Verify(repo, genesis, head string) (int, error) {
	v, headID, err := open(repo, head)
	if err != nil {
		return 0, err
	}
	defer v.close()
	if genesis, err = v.fullID("-genesis", genesis); err != nil {
		return 0, err
	}
	return v.walk(genesis, headID)
}

// fullID checks that id is complete, so that it names exactly one object.
func (v *verifier) fullID(name, id string) (string, error) {
	id = strings.ToLower(id)
	if !v.objects.algo.isID(id) {
		return "", fmt.Errorf("%s must be a full %d-character hex commit ID", name, v.objects.algo.hexLen)
	}
	return id, nil
}

func (v *verifier) close() {
	if v.objects != nil {
		v.objects.close()
	}
	os.RemoveAll(v.tmp)
}

// open resolves head in repo, then sets up the private repository that
// everything else runs in. The caller must close the verifier.
func open(repo, head string) (_ *verifier, headID string, err error) {
	format, err := targetGit(repo, "rev-parse", "--show-object-format")
	if err != nil {
		return nil, "", err
	}
	algo, ok := algorithms[format]
	if !ok {
		return nil, "", fmt.Errorf("unsupported object format %q", format)
	}
	shallow, err := targetGit(repo, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return nil, "", err
	}
	if shallow != "false" {
		return nil, "", errors.New("repository is shallow: full history is required")
	}
	common, err := targetGit(repo, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return nil, "", err
	}
	if head == "" || strings.HasPrefix(head, "-") {
		return nil, "", fmt.Errorf("invalid head ref %q", head)
	}
	headID, err = targetGit(repo, "rev-parse", "--verify", head)
	if err != nil {
		return nil, "", fmt.Errorf("resolve %q: %w", head, err)
	}

	tmp, err := os.MkdirTemp("", "trustcheck-")
	if err != nil {
		return nil, "", err
	}
	v := &verifier{tmp: tmp, gitDir: filepath.Join(tmp, "repo.git"), commits: map[string]*commit{}}
	defer func() {
		if err != nil {
			v.close()
		}
	}()
	if err = v.initRepo(format, filepath.Join(common, "objects")); err != nil {
		return nil, "", err
	}
	v.objects, err = v.startObjectReader(algo)
	if err != nil {
		return nil, "", err
	}
	return v, headID, nil
}

func (v *verifier) walk(genesis, head string) (int, error) {
	head, err := v.objects.peel(head)
	if err != nil {
		return 0, err
	}

	// First-parent chain, newest first, excluding genesis.
	var chain []string
	for id := head; id != genesis; {
		c, err := v.commit(id)
		if err != nil {
			return 0, err
		}
		chain = append(chain, id)
		if len(c.parents) == 0 {
			return 0, fmt.Errorf("genesis %s is not on the first-parent chain of %s", genesis, head)
		}
		id = c.parents[0]
	}

	// seen is everything reachable from the last verified first-parent commit.
	seen := map[string]bool{}
	ancestors, err := v.unseen([]string{genesis}, seen)
	if err != nil {
		return 0, err
	}
	for _, id := range ancestors {
		seen[id] = true
	}
	trusted, err := v.signersAt(genesis)
	if err != nil {
		return 0, fmt.Errorf("commit %s: %w", genesis, err)
	}

	count := 0
	for i := len(chain) - 1; i >= 0; i-- {
		id := chain[i]
		c, err := v.commit(id)
		if err != nil {
			return 0, err
		}
		brought, err := v.unseen(c.parents[1:], seen)
		if err != nil {
			return 0, err
		}
		either := append(append([]signer{}, trusted.allowed...), trusted.agent...)
		for _, b := range brought {
			if err := v.checkSignature(b, either); err != nil {
				return 0, fmt.Errorf("commit %s (brought in by merge %s): %w", b, id, err)
			}
			seen[b] = true
			count++
		}
		if err := v.checkSignature(id, trusted.allowed); err != nil {
			return 0, fmt.Errorf("commit %s: %w", id, err)
		}
		seen[id] = true
		count++
		if trusted, err = v.signersAt(id); err != nil {
			return 0, fmt.Errorf("commit %s: %w", id, err)
		}
	}
	return count, nil
}

// unseen returns the commits reachable from tips but not in seen, parents
// before children. seen must be closed under ancestry.
func (v *verifier) unseen(tips []string, seen map[string]bool) ([]string, error) {
	type frame struct {
		id       string
		expanded bool
	}
	var stack []frame
	for i := len(tips) - 1; i >= 0; i-- {
		stack = append(stack, frame{id: tips[i]})
	}
	var order []string
	visited := map[string]bool{}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if f.expanded {
			order = append(order, f.id)
			continue
		}
		if seen[f.id] || visited[f.id] {
			continue
		}
		visited[f.id] = true
		c, err := v.commit(f.id)
		if err != nil {
			return nil, err
		}
		stack = append(stack, frame{id: f.id, expanded: true})
		for i := len(c.parents) - 1; i >= 0; i-- {
			stack = append(stack, frame{id: c.parents[i]})
		}
	}
	return order, nil
}

// signersAt reads and validates the signer files in a commit's tree.
func (v *verifier) signersAt(id string) (signers, error) {
	var s signers
	c, err := v.commit(id)
	if err != nil {
		return s, err
	}
	for _, name := range []string{allowedFile, agentFile} {
		data, found, err := v.objects.file(c.tree, "trust", name)
		if err != nil {
			return s, fmt.Errorf("trust/%s: %w", name, err)
		}
		if !found {
			if name == allowedFile {
				return s, fmt.Errorf("trust/%s is missing", name)
			}
			continue
		}
		list, err := parseSigners(data)
		if err != nil {
			return s, fmt.Errorf("trust/%s: %w", name, err)
		}
		if name == agentFile {
			s.agent = list
			continue
		}
		if len(list) == 0 {
			return s, fmt.Errorf("trust/%s has no entries", name)
		}
		s.allowed = list
	}
	return s, nil
}
