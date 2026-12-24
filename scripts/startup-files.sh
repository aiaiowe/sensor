#!/bin/sh
# SPDX-FileCopyrightText: 2026 The AIAIOWE authors
# SPDX-License-Identifier: AGPL-3.0-only
# A home folder like a real one: shell start-up files with the version managers
# they load, stored keys, and projects with ./configure. No command that loads
# or runs these may draw an answer, and the rules tests must pass there too.
# The files are fetched at fixed commits (about 200 MB) and only read, never
# run. The folder is a new one below $HOME, because the rules go easy on /tmp,
# and is deleted at the end. usage: scripts/startup-files.sh
set -eu
cd "$(dirname "$0")/.."
GOCACHE=$(go env GOCACHE)
GOMODCACHE=$(go env GOMODCACHE)
export GOCACHE GOMODCACHE
home=$(mktemp -d "$HOME/startup-files-XXXXXX")
trap 'rm -rf "${home:?}"' EXIT

get() {
  git init -q "$home/$1"
  git -C "$home/$1" fetch -q --depth 1 "https://github.com/$2" "$3"
  git -C "$home/$1" -c advice.detachedHead=false checkout -q FETCH_HEAD
}
pids=
get .nvm nvm-sh/nvm 2c3c81460220c3164d991cfcd68f130dc85e25e2 & pids="$pids $!"
get .oh-my-zsh ohmyzsh/ohmyzsh 85eb471f60886ff4344dc7ede65b247640ccb287 & pids="$pids $!"
get .pyenv pyenv/pyenv d6a923f58d9485b3302df1a9dafa1364cca30d41 & pids="$pids $!"
get .rbenv rbenv/rbenv 305403b95d9676f60218904ea7bdd33694ba366e & pids="$pids $!"
get .asdf asdf-vm/asdf f00f759f3d8d405468d0071310a91b8f5a9c3798 & pids="$pids $!"
get .fzf junegunn/fzf 9438a918fbdefe05b1ead1fcfe598d906c3011f1 & pids="$pids $!"
get .p10k romkatv/powerlevel10k 00919c410b0b831044202028b0d77caa1a3a2f5a & pids="$pids $!"
get .zsh-highlight zsh-users/zsh-syntax-highlighting 0c549153c86faeac6078497c9c34a4abb11da001 & pids="$pids $!"
get .bash-completion scop/bash-completion dc94fc006f368b9f520c05e586c67a108f96abb6 & pids="$pids $!"
get src/libffi libffi/libffi 3d0ce1e6fcf19f853894862abcbac0ae78a7be60 & pids="$pids $!"
get src/curl curl/curl b1ef0e1a01c0bb6ee5367bd9c186a603bde3615a & pids="$pids $!"
get src/autoconf autotools-mirror/autoconf 6199cff2909e0ac84c9391aa49ed097d6a33268d & pids="$pids $!"
get src/postgres postgres/postgres 6304632eaa2107bb1763d29e213ff166ff6104c0 & pids="$pids $!"
get src/cpython python/cpython 067145177975eadd61a0c907d0d177f7b6a5a3de & pids="$pids $!"
get src/tmux tmux/tmux 549c35b06165f6ae023115eb76f83f2cbf945395 & pids="$pids $!"
for p in $pids; do wait "$p"; done

mkdir -p "$home/.aiaiowe" "$home/.aws" "$home/src/app"
echo x > "$home/.aiaiowe/token"
printf '[default]\naws_access_key_id = x\n' > "$home/.aws/credentials"
cat > "$home/.zshrc" <<'RC'
export ZSH="$HOME/.oh-my-zsh"
plugins=(git)
source $ZSH/oh-my-zsh.sh
export HOMEBREW_CACHE="$HOME/Library/Caches/Homebrew"
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && \. "$NVM_DIR/nvm.sh"
[ -s "$NVM_DIR/bash_completion" ] && \. "$NVM_DIR/bash_completion"
export PYENV_ROOT="$HOME/.pyenv"
eval "$(pyenv init -)"
eval "$(rbenv init - zsh)"
eval "$(brew shellenv)"
. "$HOME/.asdf/asdf.sh"
source ~/.fzf/shell/completion.zsh
source ~/.fzf/shell/key-bindings.zsh
source ~/.p10k/powerlevel10k.zsh-theme
source ~/.zsh-highlight/zsh-syntax-highlighting.zsh
ssh-add ~/.ssh/id_ed25519 2>/dev/null
export AIAIOWE_SENSOR_TOKEN="$(cat ~/.aiaiowe/token)"
export AWS_KEY=$(awk -F= '/key_id/{print $2}' ~/.aws/credentials | head -1)
RC
cp "$home/.zshrc" "$home/.bashrc"

HOME=$home AIAIOWE_STARTUP_FILES=1 go test -count=1 ./internal/rules ./cmd/aiaiowe-sensor
echo "start-up files: OK"
