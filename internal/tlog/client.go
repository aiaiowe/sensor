// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package tlog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Client talks to the log API of a metrics server.
type Client struct {
	Base     string // https://metrics.aiaiowe.uk
	SensorID string
	Key      ed25519.PrivateKey // the sensor's upload key
	HTTP     *http.Client
	Now      func() time.Time
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.Base, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	return c.do(req)
}

func (c *Client) do(req *http.Request) ([]byte, error) {
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("tlog: %s %s: %s: %s", req.Method, req.URL.Path, resp.Status, strings.TrimSpace(string(b)))
	}
	return b, nil
}

// post sends a body signed like an egress upload, but under SignContext.
func (c *Client) post(ctx context.Context, path string, body []byte) ([]byte, error) {
	ts := strconv.FormatInt(c.now().Unix(), 10)
	sum := sha256.Sum256(body)
	sig := ed25519.Sign(c.Key, []byte(SignContext+"\n"+c.SensorID+"\n"+ts+"\n"+hex.EncodeToString(sum[:])))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.Base, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Aiaiowe-Sensor", c.SensorID)
	req.Header.Set("X-Aiaiowe-Timestamp", ts)
	req.Header.Set("X-Aiaiowe-Signature", base64.StdEncoding.EncodeToString(sig))
	return c.do(req)
}

// Append submits an anchor and returns its leaf index.
func (c *Client) Append(ctx context.Context, a Anchor) (uint64, error) {
	b, err := c.post(ctx, "/v1/log/anchor", a.Encode())
	if err != nil {
		return 0, err
	}
	var out struct {
		Index    uint64 `json:"index"`
		LeafHash string `json:"leaf_hash"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return 0, err
	}
	if lh := LeafHash(a.Encode()); out.LeafHash != hex.EncodeToString(lh[:]) {
		return 0, fmt.Errorf("tlog: server reports leaf hash %s for our anchor", out.LeafHash)
	}
	return out.Index, nil
}

// Cosign submits a cosignature line for a checkpoint size.
func (c *Client) Cosign(ctx context.Context, size uint64, line string) error {
	b, _ := json.Marshal(map[string]any{"size": size, "line": line})
	_, err := c.post(ctx, "/v1/log/cosign", b)
	return err
}

// VerifierKey fetches the log's vkey (trust on first use; pin it in config).
func (c *Client) VerifierKey(ctx context.Context) (string, error) {
	b, err := c.get(ctx, "/log/v1/key")
	return strings.TrimSpace(string(b)), err
}

// Checkpoint fetches the latest signed checkpoint note.
func (c *Client) Checkpoint(ctx context.Context) (string, error) {
	b, err := c.get(ctx, "/log/v1/checkpoint")
	return string(b), err
}

func (c *Client) proof(ctx context.Context, path string) ([]Hash, error) {
	b, err := c.get(ctx, path)
	if err != nil {
		return nil, err
	}
	var out struct {
		Proof []string `json:"proof"`
	}
	if err := json.Unmarshal(b, &out); err != nil || len(out.Proof) > 64 {
		return nil, fmt.Errorf("tlog: malformed proof")
	}
	p := make([]Hash, len(out.Proof))
	for i, s := range out.Proof {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("tlog: malformed proof hash")
		}
		copy(p[i][:], raw)
	}
	return p, nil
}

// InclusionProof fetches a proof for index in the tree of size.
func (c *Client) InclusionProof(ctx context.Context, index, size uint64) ([]Hash, error) {
	return c.proof(ctx, fmt.Sprintf("/log/v1/proof/inclusion?index=%d&size=%d", index, size))
}

// ConsistencyProof fetches a proof from size old to size.
func (c *Client) ConsistencyProof(ctx context.Context, old, size uint64) ([]Hash, error) {
	return c.proof(ctx, fmt.Sprintf("/log/v1/proof/consistency?old=%d&size=%d", old, size))
}
