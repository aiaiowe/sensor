// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testKey is a signing key for tests. sk keys simulate a FIDO authenticator.
type testKey struct {
	priv  ed25519.PrivateKey
	pub   PublicKey
	flags byte
}

func newKey(t *testing.T, sk bool) *testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if sk {
		putStr(&b, []byte(typeSKEd25519))
		putStr(&b, pub)
		putStr(&b, []byte("ssh:aiaiowe"))
	} else {
		putStr(&b, []byte(typeEd25519))
		putStr(&b, pub)
	}
	k, err := parseKeyBlob(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return &testKey{priv: priv, pub: k, flags: flagUserPresent | flagUserVerified}
}

// sign makes an armored SSHSIG, as ssh-keygen -Y sign would.
func (k *testKey) sign(msg []byte, ns string) []byte {
	h := sha512.Sum512(msg)
	data := signedData(ns, nil, "sha512", h[:])
	var sig bytes.Buffer
	putStr(&sig, []byte(k.pub.Type))
	if k.pub.Type == typeSKEd25519 {
		counter := []byte{0, 0, 0, 7}
		putStr(&sig, ed25519.Sign(k.priv, skSignedData(k.pub.Application, k.flags, counter, data)))
		sig.WriteByte(k.flags)
		sig.Write(counter)
	} else {
		putStr(&sig, ed25519.Sign(k.priv, data))
	}
	var blob bytes.Buffer
	blob.WriteString("SSHSIG")
	var v [4]byte
	binary.BigEndian.PutUint32(v[:], 1)
	blob.Write(v[:])
	putStr(&blob, k.pub.blob)
	putStr(&blob, []byte(ns))
	putStr(&blob, nil)
	putStr(&blob, []byte("sha512"))
	putStr(&blob, sig.Bytes())
	enc := base64.StdEncoding.EncodeToString(blob.Bytes())
	var out bytes.Buffer
	out.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(enc) > 70 {
		out.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	out.WriteString(enc + "\n-----END SSH SIGNATURE-----\n")
	return out.Bytes()
}

// fixture builds a valid feed directory.
type fixture struct {
	t                   *testing.T
	root, feedK, tsK    *testKey
	now                 time.Time
	dlg                 Delegation
	ts                  Timestamp
	feed                Feed
	signDlg, signTS     *testKey // override signers
	signFeed            *testKey
	rawFeed, rawDlg     []byte // override bytes
	dlgNS, tsNS, feedNS string
}

var t0 = time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, root: newKey(t, true), feedK: newKey(t, false), tsK: newKey(t, false), now: t0}
	f.dlg = Delegation{Type: DelegationType, Serial: 1, Expires: t0.AddDate(1, 0, 0),
		FeedKeys: []string{f.feedK.pub.String()}, TimestampKeys: []string{f.tsK.pub.String()}}
	f.feed = Feed{Type: FeedType, Serial: 5, Issued: t0, Tier: "community", Indicators: []Indicator{
		{ID: "01JF0000000000000000000001", Type: TypeDest, MatchForm: "plain", Match: Match{Host: "evil.example"}, Action: "deny", Severity: 90, Confidence: 80},
		{ID: "01JF0000000000000000000002", Type: TypePackage, MatchForm: "plain", Match: Match{Ecosystem: "npm", Name: "reqeusts-async", Versions: []string{"1.0.2"}}, Action: "ask", Severity: 70, Confidence: 60},
	}}
	f.ts = Timestamp{Type: TimestampType, Serial: 5, DelegationSerial: 1, Expires: t0.Add(24 * time.Hour)}
	f.dlgNS, f.tsNS, f.feedNS = NamespaceDelegation, NamespaceTimestamp, NamespaceFeed
	return f
}

func (f *fixture) roots() []PublicKey { return []PublicKey{f.root.pub} }

// write puts the documents in a new directory and returns it.
func (f *fixture) write() string {
	f.t.Helper()
	dir := f.t.TempDir()
	feed := f.rawFeed
	if feed == nil {
		feed, _ = json.Marshal(f.feed)
	}
	ts := f.ts
	if ts.FeedSHA256 == "" {
		ts.FeedSHA256 = sha256Hex(feed)
	}
	tsb, _ := json.Marshal(ts)
	dlg := f.rawDlg
	if dlg == nil {
		dlg, _ = json.Marshal(f.dlg)
	}
	or := func(k, d *testKey) *testKey {
		if k != nil {
			return k
		}
		return d
	}
	put := func(name string, b []byte, k *testKey, ns string) {
		must(f.t, os.WriteFile(filepath.Join(dir, name), b, 0o600))
		must(f.t, os.WriteFile(filepath.Join(dir, name+SigSuffix), k.sign(b, ns), 0o600))
	}
	put(DelegationFile, dlg, or(f.signDlg, f.root), f.dlgNS)
	put(TimestampFile, tsb, or(f.signTS, f.tsK), f.tsNS)
	put(FeedFile, feed, or(f.signFeed, f.feedK), f.feedNS)
	return dir
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
