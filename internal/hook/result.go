// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package hook

import (
	"encoding/json"
	"slices"
	"strings"
)

// Result is what a tool brought back. It is a type of its own, like
// StopInput, so that it cannot end up in the evidence log with an Input.
type Result struct {
	Response json.RawMessage `json:"tool_response"`
	Error    string          `json:"error"`
}

// Texts are the texts in a result, in whatever shape it comes.
func (r *Result) Texts() []string {
	out := []string{r.Error}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			out = append(out, v)
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			for k, x := range v {
				if k != "data" { // the bytes of a picture
					walk(x)
				} else if _, ok := x.(string); !ok || v["type"] != "image" && v["type"] != "audio" {
					walk(x)
				}
			}
		}
	}
	var v any
	if json.Unmarshal(r.Response, &v) == nil {
		walk(v)
	}
	return slices.DeleteFunc(out, func(s string) bool { return strings.TrimSpace(s) == "" })
}
