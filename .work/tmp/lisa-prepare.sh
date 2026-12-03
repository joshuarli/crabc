#!/bin/sh
set -eu
cd /home/josh/repos/crabc
export PATH=/home/josh/docker-static/docker:$PATH
export DOCKER_HOST=unix:///var/run/docker.sock
grep -qx "/.work/" .git/info/exclude || echo "/.work/" >> .git/info/exclude
git worktree add -q .work/wt/f3 --detach main 2>/dev/null || true
cd .work/wt/f3
mkdir -p .work/tmp
exec >> .work/tmp/prepare.log 2>&1
echo "prepare $$ $(date -u +%H:%M:%S)"
scripts/lanes/prepare-worktree.sh
echo "prepare done $(date -u +%H:%M:%S)"
