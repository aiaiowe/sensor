// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package trust

import (
	"errors"
	"fmt"
	"strings"
)

// Registry names one signed version of the keys in a clone of the trust
// repository. Commit may be empty, which accepts whatever Tag points at.
type Registry struct {
	Dir, Genesis, Tag, Commit string
}

// CompareKeys checks that the keys in repo's trust directory at head are
// exactly those in the registry version, having first verified that version.
func CompareKeys(repo, head string, reg Registry) error {
	want, err := reg.keys()
	if err != nil {
		return fmt.Errorf("trust repository: %w", err)
	}
	v, id, err := open(repo, head)
	if err != nil {
		return err
	}
	defer v.close()
	if id, err = v.objects.peel(id); err != nil {
		return err
	}
	have, err := v.signersAt(id)
	if err != nil {
		return err
	}
	return errors.Join(
		sameKeys("trust/"+allowedFile, have.allowed, want.allowed),
		sameKeys("trust/"+agentFile, have.agent, want.agent),
	)
}

// keys verifies the registry's history and tag, and reads the keys it lists.
func (reg Registry) keys() (signers, error) {
	var s signers
	ref := "refs/tags/" + reg.Tag
	v, tagID, err := open(reg.Dir, ref)
	if err != nil {
		return s, err
	}
	defer v.close()
	genesis, err := v.fullID("-registry-genesis", reg.Genesis)
	if err != nil {
		return s, err
	}
	data, err := v.objects.readType(tagID, "tag")
	if err != nil {
		return s, fmt.Errorf("%s: %w", ref, err)
	}
	id, err := parseTag(v.objects.algo, data, reg.Tag)
	if err != nil {
		return s, fmt.Errorf("%s: %w", ref, err)
	}
	if reg.Commit != "" {
		pinned, err := v.fullID("-registry-commit", reg.Commit)
		if err != nil {
			return s, err
		}
		if id != pinned {
			return s, fmt.Errorf("%s points at %s, not the pinned %s", ref, id, pinned)
		}
	}
	if _, err := v.walk(genesis, id); err != nil {
		return s, err
	}
	if s, err = v.signersAt(id); err != nil {
		return s, err
	}
	// Product agents have no authority in the registry, so it lists them
	// outside trust/. An agent key inside it could sign registry commits.
	if len(s.agent) != 0 {
		return s, fmt.Errorf("trust/%s must not exist in the trust repository", agentFile)
	}
	if err := v.gitVerify("verify-tag", tagID, s.allowed); err != nil {
		return s, fmt.Errorf("%s: %w", ref, err)
	}
	c, err := v.commit(id)
	if err != nil {
		return s, err
	}
	agents, found, err := v.objects.file(c.tree, "products", agentFile)
	if err != nil || !found {
		return s, errors.Join(fmt.Errorf("products/%s is missing or unreadable", agentFile), err)
	}
	if s.agent, err = parseSigners(agents); err != nil {
		return s, fmt.Errorf("products/%s: %w", agentFile, err)
	}
	return s, nil
}

// parseTag returns the commit that an SSH-signed annotated tag points at. The
// name inside the tag must match, or an old tag could be served as a new one.
func parseTag(algo algorithm, data []byte, name string) (string, error) {
	headers, body, _ := strings.Cut(string(data), "\n\n")
	lines := strings.Split(headers, "\n")
	if len(lines) != 4 || lines[1] != "type commit" || !strings.HasPrefix(lines[3], "tagger ") {
		return "", errors.New("not a plain annotated tag on a commit")
	}
	id, ok := strings.CutPrefix(lines[0], "object ")
	if !ok || !algo.isID(id) {
		return "", errors.New("malformed tag")
	}
	if lines[2] != "tag "+name {
		return "", errors.New("the signed tag has a different name")
	}
	if !strings.Contains("\n"+body, "\n-----BEGIN SSH SIGNATURE-----\n") {
		return "", errors.New("not signed with an SSH key")
	}
	return id, nil
}

// sameKeys compares entries in any order, ignoring comments and principals,
// neither of which affects what a key may sign.
func sameKeys(file string, have, want []signer) error {
	missing, extra := map[signer]bool{}, map[signer]bool{}
	for _, s := range want {
		missing[s] = true
	}
	for _, s := range have {
		if !missing[s] {
			extra[s] = true
		}
	}
	for _, s := range have {
		delete(missing, s)
	}
	var errs []error
	for s := range missing {
		errs = append(errs, fmt.Errorf("%s lacks %s", file, s))
	}
	for s := range extra {
		errs = append(errs, fmt.Errorf("%s has %s, which the trust repository does not list", file, s))
	}
	return errors.Join(errs...)
}

func (s signer) String() string {
	return fmt.Sprintf("%s %s (namespaces %q)", s.keyType, s.keyB64, s.namespaces)
}
