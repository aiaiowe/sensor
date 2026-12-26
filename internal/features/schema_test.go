// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package features

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/rules"
)

// TestPublishedSchemaMatchesCode keeps schema/egress-event.v7.json and the
// Event type in lock step: same field names, same enums, same rule IDs.
func TestPublishedSchemaMatchesCode(t *testing.T) {
	b, err := os.ReadFile("../../schema/egress-event.v7.json")
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		AdditionalProperties bool `json:"additionalProperties"`
		Properties           map[string]struct {
			Enum  []string `json:"enum"`
			Items struct {
				Enum []string `json:"enum"`
			} `json:"items"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if s.AdditionalProperties {
		t.Error("schema must set additionalProperties: false")
	}
	typ := reflect.TypeOf(Event{})
	var codeFields []string
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		codeFields = append(codeFields, name)
		p, ok := s.Properties[name]
		if !ok {
			t.Errorf("field %s missing from published schema", name)
			continue
		}
		if e, ok := enums[f.Name]; ok && f.Name != "SchemaVersion" {
			var want []string
			for v := range e {
				if v != "" {
					want = append(want, v)
				}
			}
			if f.Type.Kind() == reflect.Slice {
				p.Enum = p.Items.Enum
			}
			if !sameSet(want, p.Enum) {
				t.Errorf("enum for %s differs: code %v schema %v", name, want, p.Enum)
			}
		}
	}
	if len(codeFields) != len(s.Properties) {
		t.Errorf("schema has %d properties, code has %d", len(s.Properties), len(codeFields))
	}
	var ruleIDs []string
	for id := range rules.Registry {
		ruleIDs = append(ruleIDs, id)
	}
	if !sameSet(ruleIDs, s.Properties["rule_ids"].Items.Enum) {
		t.Errorf("rule_ids enum differs from rules.Registry")
	}
}

func sameSet(a, b []string) bool {
	a, b = append([]string{}, a...), append([]string{}, b...)
	sort.Strings(a)
	sort.Strings(b)
	return reflect.DeepEqual(a, b)
}
