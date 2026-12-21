#!/bin/sh
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
# CLA gate for pull requests (CI job "cla"). Passes when the branch lives in
# this repository (only people with write access can push one), when the PR
# author is an owner, member or collaborator, or when every commit author's
# GitHub user ID appears in .github/cla/signatures.txt. Needs GH_TOKEN, PR,
# ASSOC, HEAD_REPO and GITHUB_REPOSITORY.
set -eu
if [ "${HEAD_REPO:-}" = "$GITHUB_REPOSITORY" ]; then
  echo "cla: branch in $GITHUB_REPOSITORY (write access); covered"
  exit 0
fi
case "$ASSOC" in
  OWNER|MEMBER|COLLABORATOR) echo "cla: author is $ASSOC; covered"; exit 0 ;;
esac
sig=.github/cla/signatures.txt
ids=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$PR/commits?per_page=100" \
  --jq '.[] | "\(.author.id // "none") \(.commit.author.email)"')
fail=0
echo "$ids" | while read -r id email; do
  if [ "$id" = none ]; then
    echo "cla: commit author $email has no GitHub account linked; link the email or amend the author" >&2
    exit 1
  fi
  if grep -Eq "^$id [^ ]+ [0-9]{4}-[0-9]{2}-[0-9]{2} CLA-v1\$" "$sig"; then
    echo "cla: user $id signed"
  else
    echo "cla: user $id has not signed the CLA; see CLA.md" >&2
    exit 1
  fi
done || fail=1
exit "$fail"
