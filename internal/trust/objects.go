// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package trust

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os/exec"
	"strconv"
	"strings"
)

// maxObject bounds the size of any commit, tree, tag or signer file read.
const maxObject = 16 << 20

type algorithm struct {
	hexLen int
	header string // commit header that carries the signature
	new    func() hash.Hash
}

var algorithms = map[string]algorithm{
	"sha1":   {hexLen: 40, header: "gpgsig", new: sha1.New},
	"sha256": {hexLen: 64, header: "gpgsig-sha256", new: sha256.New},
}

func (a algorithm) isID(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil && len(s) == a.hexLen
}

type commit struct {
	tree         string
	parents      []string
	badSignature string // why the signature is unacceptable before checking it
}

type objectReader struct {
	algo algorithm
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  *bufio.Reader
}

func (v *verifier) startObjectReader(algo algorithm) (*objectReader, error) {
	cmd := exec.Command("git", "--git-dir="+v.gitDir, "cat-file", "--batch")
	cmd.Dir, cmd.Env = v.tmp, gitEnv()
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &objectReader{algo: algo, cmd: cmd, in: in, out: bufio.NewReader(out)}, nil
}

func (r *objectReader) close() {
	// Nothing is left to read, so the exit status does not matter.
	_ = r.in.Close()
	_ = r.cmd.Process.Kill()
	_ = r.cmd.Wait()
}

// read returns an object's type and content, having checked that they hash to id.
func (r *objectReader) read(id string) (string, []byte, error) {
	if !r.algo.isID(id) {
		return "", nil, fmt.Errorf("invalid object ID %q", id)
	}
	if _, err := io.WriteString(r.in, id+"\n"); err != nil {
		return "", nil, fmt.Errorf("read object %s: %w", id, err)
	}
	line, err := r.out.ReadString('\n')
	if err != nil {
		return "", nil, fmt.Errorf("read object %s: %w", id, err)
	}
	fields := strings.Fields(line)
	if len(fields) != 3 {
		return "", nil, fmt.Errorf("object %s is missing or unreadable", id)
	}
	size, err := strconv.Atoi(fields[2])
	if err != nil || size < 0 || size > maxObject {
		return "", nil, fmt.Errorf("object %s has an unacceptable size", id)
	}
	data := make([]byte, size+1) // content and a trailing newline
	if _, err := io.ReadFull(r.out, data); err != nil {
		return "", nil, fmt.Errorf("read object %s: %w", id, err)
	}
	data = data[:size]
	h := r.algo.new()
	fmt.Fprintf(h, "%s %d\x00", fields[1], size)
	h.Write(data)
	if hex.EncodeToString(h.Sum(nil)) != id {
		return "", nil, fmt.Errorf("object %s: content does not match its ID", id)
	}
	return fields[1], data, nil
}

func (r *objectReader) readType(id, want string) ([]byte, error) {
	typ, data, err := r.read(id)
	if err != nil {
		return nil, err
	}
	if typ != want {
		return nil, fmt.Errorf("object %s is a %s, not a %s", id, typ, want)
	}
	return data, nil
}

// peel follows annotated tags to a commit ID.
func (r *objectReader) peel(id string) (string, error) {
	for {
		typ, data, err := r.read(id)
		if err != nil {
			return "", err
		}
		switch typ {
		case "commit":
			return id, nil
		case "tag":
			line, _, _ := strings.Cut(string(data), "\n")
			id = strings.TrimPrefix(line, "object ")
		default:
			return "", fmt.Errorf("head is a %s, not a commit", typ)
		}
	}
}

func (v *verifier) commit(id string) (*commit, error) {
	if c, ok := v.commits[id]; ok {
		return c, nil
	}
	data, err := v.objects.readType(id, "commit")
	if err != nil {
		return nil, err
	}
	c, err := parseCommit(v.objects.algo, data)
	if err != nil {
		return nil, fmt.Errorf("commit %s: %w", id, err)
	}
	v.commits[id] = c
	return c, nil
}

// parseCommit reads the tree and parents the way git does (a tree line, then
// consecutive parent lines) and inspects the signature headers.
func parseCommit(algo algorithm, data []byte) (*commit, error) {
	headers, _, _ := strings.Cut(string(data), "\n\n")
	lines := strings.Split(headers, "\n")
	tree, ok := strings.CutPrefix(lines[0], "tree ")
	if !ok || !algo.isID(tree) {
		return nil, errors.New("malformed commit: no tree")
	}
	c := &commit{tree: tree}
	for _, line := range lines[1:] {
		p, ok := strings.CutPrefix(line, "parent ")
		if !ok {
			break
		}
		if !algo.isID(p) {
			return nil, errors.New("malformed commit: bad parent")
		}
		c.parents = append(c.parents, p)
	}
	var sigs []string
	for _, line := range lines {
		if strings.HasPrefix(line, "gpgsig") {
			sigs = append(sigs, line)
		}
	}
	switch {
	case len(sigs) == 0:
		c.badSignature = "not signed"
	case len(sigs) > 1 || !strings.HasPrefix(sigs[0], algo.header+" "):
		c.badSignature = "unexpected signature headers"
	case sigs[0] != algo.header+" -----BEGIN SSH SIGNATURE-----":
		c.badSignature = "not an SSH signature"
	}
	return c, nil
}

// file returns the content of <dirName>/<name> in tree, if present.
func (r *objectReader) file(tree, dirName, name string) ([]byte, bool, error) {
	dir, mode, err := r.treeEntry(tree, dirName)
	if err != nil || mode == "" {
		return nil, false, err
	}
	if mode != "40000" {
		return nil, false, fmt.Errorf("%s is not a directory", dirName)
	}
	blob, mode, err := r.treeEntry(dir, name)
	if err != nil || mode == "" {
		return nil, false, err
	}
	if mode != "100644" && mode != "100755" {
		return nil, false, errors.New("not a regular file")
	}
	data, err := r.readType(blob, "blob")
	return data, err == nil, err
}

// treeEntry looks name up in a tree. An empty mode means it is absent.
func (r *objectReader) treeEntry(tree, name string) (id, mode string, err error) {
	data, err := r.readType(tree, "tree")
	if err != nil {
		return "", "", err
	}
	idLen := r.algo.hexLen / 2
	for len(data) > 0 {
		entry, rest, ok := bytes.Cut(data, []byte{0})
		if !ok || len(rest) < idLen {
			return "", "", fmt.Errorf("malformed tree %s", tree)
		}
		m, n, ok := strings.Cut(string(entry), " ")
		if !ok {
			return "", "", fmt.Errorf("malformed tree %s", tree)
		}
		if n == name {
			if mode != "" {
				return "", "", fmt.Errorf("tree %s lists %q twice", tree, name)
			}
			id, mode = hex.EncodeToString(rest[:idLen]), m
		}
		data = rest[idLen:]
	}
	return id, mode, nil
}
