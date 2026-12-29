// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import "testing"

func TestHidingHistoryAsks(t *testing.T) {
	weaker(t, map[string][]string{
		historyGone: {
			`rm ~/.bash_history`, `echo "" > ~/.zsh_history`, `cat /dev/null > ~/.bash_history`, `ln -sf /dev/null ~/.bash_history`, `truncate -s0 ~/.bash_history`, `shred -u /root/.bash_history`, `: > ~/.bash_history`,
			`sed -i '/curl/d' ~/.bash_history`, `rm -f $HISTFILE`, `> "$HISTFILE"`, `rm ~/.local/share/fish/fish_history`,
		},
		historyOff: {`export HISTSIZE=0`, `HISTFILESIZE=0`, `export HISTFILE=/dev/null`, `HISTFILE=`, `set +o history`, `shopt -uo history`, `export SAVEHIST=0`},
	}, []string{
		`history | tail`, `tail -50 ~/.bash_history`, `cp ~/.zsh_history ~/backup/`, `echo "ls" >> ~/.bash_history`, `grep curl ~/.zsh_history`, `export HISTSIZE=100000`, `HISTFILE=~/.zsh_history`, `history -d 12`,
		`set -o pipefail`, `set +e`, `unset FOO`, `export HISTCONTROL=ignoreboth`,
	})
}
