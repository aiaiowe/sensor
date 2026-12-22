// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/server"
	"github.com/aiaiowe/sensor/internal/store"
	"github.com/aiaiowe/sensor/internal/tlog"
	"github.com/aiaiowe/sensor/internal/upload"
)

func tlogPaths(c *config.Config) (state, receipts string) {
	d := filepath.Dir(c.EvidenceLog)
	return filepath.Join(d, "tlog-state.json"), filepath.Join(d, "tlog-receipts.jsonl")
}

func tlogOrigin(c *config.Config) (string, error) {
	u, err := url.Parse(c.Upload.URL)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("transparency log: bad upload URL %q", c.Upload.URL)
	}
	return u.Host + "/ce-log/v1", nil
}

func newWitness(c *config.Config, ev *store.Log, s *server.Server, log *slog.Logger) (*tlog.Witness, error) {
	key, err := upload.LoadKey(c.Upload.KeyFile)
	if err != nil {
		return nil, err
	}
	origin, err := tlogOrigin(c)
	if err != nil {
		return nil, err
	}
	pinned := c.TLog.LogKey
	if pinned == "" {
		pinned = tlog.BuiltinKey(origin)
	}
	state, receipts := tlogPaths(c)
	return &tlog.Witness{
		Client:    &tlog.Client{Base: c.Upload.URL, SensorID: c.SensorID, Key: key},
		Origin:    origin,
		PinnedKey: pinned,
		StatePath: state,
		Receipts:  receipts,
		Head: func() (uint64, string, error) {
			// Anchor only what is on disk.
			if err := ev.Sync(); err != nil {
				return 0, "", err
			}
			seq, h := ev.Head()
			return seq, h, nil
		},
		Finding: s.TlogFinding,
		Log:     log,
	}, nil
}

// cmdVerifyReceipts checks every stored inclusion receipt offline.
func cmdVerifyReceipts(args []string) error {
	fs := flag.NewFlagSet("verify-receipts", flag.ExitOnError)
	cfgPath := fs.String("config", "", "sensor config")
	key := fs.String("key", "", "check against this log key only (default: the one in the config, this release or the witness state, and keys retired before it)")
	fs.Parse(args)
	c, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	statePath, receipts := tlogPaths(c)
	verify := tlog.VerifyReceipt // -key means that key and no other
	if *key == "" {
		verify = tlog.VerifyReceiptHistoric
		*key = c.TLog.LogKey
	}
	if *key == "" {
		if origin, err := tlogOrigin(c); err == nil {
			*key = tlog.BuiltinKey(origin)
		}
	}
	if *key == "" {
		b, err := os.ReadFile(statePath)
		if err != nil {
			return fmt.Errorf("no log key: pass -key or run the witness first: %w", err)
		}
		var st tlog.State
		if err := json.Unmarshal(b, &st); err != nil {
			return err
		}
		*key = st.LogKey
	}
	f, err := os.Open(receipts)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		var r tlog.Receipt
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return fmt.Errorf("receipt %d: %w", n+1, err)
		}
		if err := verify(r, *key); err != nil {
			return fmt.Errorf("receipt %d (leaf %d): %w", n+1, r.Index, err)
		}
		n++
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if n == 0 {
		return errors.New("no receipts yet")
	}
	fmt.Printf("ok: %d anchors proven included under checkpoints signed by %s\n", n, *key)
	return nil
}
