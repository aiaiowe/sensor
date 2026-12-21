// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package trust

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

type signer struct {
	namespaces      string // empty means any
	keyType, keyB64 string
}

var keyTypes = map[string]bool{
	"ssh-ed25519":                        true,
	"ssh-rsa":                            true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

// parseSigners reads the OpenSSH allowed signers format strictly: any line it
// does not fully understand is an error, and the only option is namespaces.
func parseSigners(data []byte) ([]signer, error) {
	var list []signer
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.Trim(line, " \t\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s, err := parseSigner(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		list = append(list, s)
	}
	return list, nil
}

func parseSigner(line string) (signer, error) {
	var s signer
	f, err := splitUnquoted(line, " \t")
	if err != nil {
		return s, err
	}
	// f is: principals [options] keytype key [comment...]
	k := 1
	if len(f) > 1 && !keyTypes[f[1]] {
		k = 2
		opts, err := splitUnquoted(f[1], ",")
		if err != nil {
			return s, err
		}
		for _, opt := range opts {
			name, value, _ := strings.Cut(opt, "=")
			if !strings.EqualFold(name, "namespaces") {
				return s, fmt.Errorf("option %q is not allowed", name)
			}
			inner := strings.Trim(value, `"`)
			if s.namespaces != "" || inner == "" || value != `"`+inner+`"` || strings.ContainsAny(inner, `"\`) {
				return s, errors.New("malformed namespaces option")
			}
			s.namespaces = inner
		}
	}
	if len(f) < k+2 || !keyTypes[f[k]] {
		return s, errors.New("not a signer entry with a supported key type")
	}
	s.keyType, s.keyB64 = f[k], f[k+1]
	blob, err := base64.StdEncoding.DecodeString(s.keyB64)
	if err != nil || len(blob) < 4+len(s.keyType) ||
		binary.BigEndian.Uint32(blob) != uint32(len(s.keyType)) ||
		string(blob[4:4+len(s.keyType)]) != s.keyType {
		return s, errors.New("malformed public key")
	}
	return s, nil
}

// splitUnquoted splits s at any of seps that is outside double quotes,
// dropping empty fields and keeping the quotes.
func splitUnquoted(s, seps string) ([]string, error) {
	var fields []string
	quoted, start := false, 0
	for i, r := range s {
		switch {
		case r == '"':
			quoted = !quoted
		case !quoted && strings.ContainsRune(seps, r):
			if i > start {
				fields = append(fields, s[start:i])
			}
			start = i + 1
		}
	}
	if quoted {
		return nil, errors.New("unbalanced quotes")
	}
	if start < len(s) {
		fields = append(fields, s[start:])
	}
	return fields, nil
}

// signersFile rewrites parsed entries for ssh-keygen, so that it never sees
// text from the repository that parseSigners did not check.
func signersFile(list []signer) []byte {
	var b bytes.Buffer
	for i, s := range list {
		fmt.Fprintf(&b, "signer%d ", i)
		if s.namespaces != "" {
			fmt.Fprintf(&b, "namespaces=\"%s\" ", s.namespaces)
		}
		fmt.Fprintf(&b, "%s %s\n", s.keyType, s.keyB64)
	}
	return b.Bytes()
}
