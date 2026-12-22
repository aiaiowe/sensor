// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package upload

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestFeedPass(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	entitled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		empty := sha256.Sum256(nil)
		msg := "aiaiowe-feed-pass-v1\n" + r.Header.Get(HeaderSensor) + "\n" + r.Header.Get(HeaderTimestamp) + "\n" + hex.EncodeToString(empty[:])
		sig, _ := base64.StdEncoding.DecodeString(r.Header.Get(HeaderSignature))
		if r.URL.Path != FeedPassPath || !ed25519.Verify(pub, []byte(msg), sig) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !entitled {
			http.Error(w, "no live feed", http.StatusPaymentRequired)
			return
		}
		w.Write([]byte(`{"pass":"t_x.1900000000.ab","expires":1900000000,"state":"on"}`))
	}))
	defer srv.Close()
	ctx := context.Background()
	if _, _, err := FeedPass(ctx, srv.Client(), srv.URL, "s_feedpasstest0000", priv, time.Now()); !errors.Is(err, ErrNoLiveFeed) {
		t.Fatalf("402: %v", err)
	}
	entitled = true
	p, exp, err := FeedPass(ctx, srv.Client(), srv.URL, "s_feedpasstest0000", priv, time.Now())
	if err != nil || p != "t_x.1900000000.ab" || exp.Unix() != 1900000000 {
		t.Fatalf("pass: %q %v %v", p, exp, err)
	}
}
