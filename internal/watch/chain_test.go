// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package watch

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/store"
	"github.com/aiaiowe/sensor/internal/tlog"
)

// written is a log of n records as the sensor writes it, and its chain heads.
func written(t *testing.T, n int) (lines [][]byte, heads []string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log")
	l, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		h, err := l.Append(map[string]any{"kind": "x", "n": i, "text": "<é & \u2028>"}, t0)
		if err != nil {
			t.Fatal(err)
		}
		heads = append(heads, h)
	}
	l.Close()
	b, _ := os.ReadFile(path)
	return bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n")), heads
}

func TestChain(t *testing.T) {
	a, heads := written(t, 6)
	other, _ := written(t, 6)
	anchors := []tlog.Anchor{{Seq: 0, Head: store.GenesisHash}, {Seq: 2, Head: heads[1]}, {Seq: 5, Head: heads[4]}}
	join := func(parts ...[][]byte) (out [][]byte) {
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	edited := bytes.Replace(a[2], []byte(`"n":2`), []byte(`"n":9`), 1)
	for name, c := range map[string]struct {
		lines   [][]byte
		broken  int
		matched int
		first   string
	}{
		"as written":         {a, 0, 2, ""},
		"edited":             {join(a[:2], [][]byte{edited}, a[3:]), 1, 2, "Record 3 was changed"},
		"one taken out":      {join(a[:2], a[3:]), 1, 2, "missing between 2 and 4"},
		"start taken off":    {a[2:], 2, 1, "missing between 0 and 3"},
		"end cut off":        {a[:4], 1, 1, "ends at record 4, but record 5 was anchored"},
		"swapped":            {join(a[:2], a[3:4], a[2:3], a[4:]), 3, 2, "missing between 2 and 4"},
		"not a record":       {join(a[:2], [][]byte{[]byte("{")}, a[2:]), 1, 2, "after record 2 cannot be read"},
		"rewritten":          {other, 2, 0, "Record 2 is not the one that was anchored"},
		"end rewritten":      {join(a[:3], other[3:]), 2, 1, "Record 4 does not follow"},
		"replaced meanwhile": {join(a, other), 3, 0, "After record 6 comes record 1"},
		"emptied":            {nil, 2, 0, "ends at record 0"},
	} {
		var ch Chain
		for _, l := range c.lines {
			ch.Add(l)
		}
		ch.Anchors(anchors)
		ch.Anchors(anchors) // each counts once
		s := ch.Status()
		if s.Broken != c.broken || s.Matched != c.matched || !strings.Contains(s.First, c.first) {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

func TestLogState(t *testing.T) {
	u := &UI{Sensor: "1", Asked: true}
	for _, c := range []struct {
		log  *Status
		want string
	}{
		{nil, "log being checked"},
		{&Status{}, "log empty"},
		{&Status{Records: 7}, "log intact 7 records  "},
		{&Status{Records: 7, Matched: 3}, "log intact 7 records, 3 anchored"},
		{&Status{Records: 7, Matched: 3, Broken: 2, First: "Record 3 was changed."}, "THE LOG IS NOT INTACT"},
	} {
		u.Log = c.log
		f := frame(t, u, &State{}, t0, 100, 20)
		if !strings.Contains(f, c.want) || c.log != nil && c.log.Broken > 0 && !strings.Contains(f, "Record 3 was changed.  Faults: 2.") {
			t.Errorf("%+v:\n%s", c.log, f)
		}
	}
}

func BenchmarkChain(b *testing.B) {
	r := store.Record{Seq: 1, Time: time.Unix(1, 0), PrevHash: store.GenesisHash, Salt: strings.Repeat("a", 32), Body: []byte(fmt.Sprintf(`{"x":%q}`, strings.Repeat("y", 1000)))}
	r.Hash = store.HashRecord(&r)
	line := fmt.Appendf(nil, `{"seq":1,"time":"1970-01-01T00:00:01Z","prev_hash":%q,"salt":%q,"body":%s,"hash":%q}`, r.PrevHash, r.Salt, r.Body, r.Hash)
	b.SetBytes(int64(len(line)))
	for b.Loop() {
		var c Chain
		c.Add(line)
	}
}
