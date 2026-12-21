#!/bin/sh
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
# Every Go and shell source file carries an SPDX licence header (REUSE style).
set -eu
missing=$(git ls-files '*.go' '*.sh' | while read -r f; do
  head -5 "$f" | grep -q 'SPDX-License-Identifier: AGPL-3.0-only' || echo "$f"
done)
if [ -n "$missing" ]; then
  echo "license-check: files without an SPDX-License-Identifier header:" >&2
  echo "$missing" >&2
  exit 1
fi
echo "license headers: OK"
