// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import "testing"

func TestDecodedFileIsRun(t *testing.T) {
	expect(t, map[string][]string{BashObfuscated: {
		`base64 -d x.txt > x.sh; sh x.sh`, `echo aGk= | base64 -d > /tmp/x && chmod +x /tmp/x && /tmp/x`, `base64 -D -i a -o b.py && python3 b.py`, `echo aGk= | base64 --decode | tee y.sh; bash ./y.sh`, `cd d && base64 -d a > b && ./b`, `xxd -r -p a > b; . ./b`,
		`echo aGk= | b64decode -r | sh`, `jsc -e 'eval(atob("cHJpbnQoMSk="))'`, `/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc -e 'eval(atob("eA=="))'`,
	}}, []string{
		`echo "$LOGO" | base64 -d > logo.png`, `echo "$X" | base64 -d > a.json; python3 b.py a.json`, `base64 -d a > b; file b`, `tr -d '\r' < a.sh > b.sh; sh b.sh`, `openssl enc -d -aes-256-cbc -in a -out b.sh -k "$K"; sh c.sh`, `base64 -d a > a.txt; sh a.sh`,
		`jsc -e 'print(1+1)'`,
	})
}
