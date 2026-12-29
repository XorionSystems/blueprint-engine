#!/usr/bin/env bash
# Configure this repository to run tracked .githooks automatically on git push.
set -euo pipefail
repo_root=$(git rev-parse --show-toplevel)
git -C "$repo_root" config core.hooksPath .githooks
chmod +x "$repo_root/.githooks/pre-push" "$repo_root/bin/gate"
echo "Installed core.hooksPath=.githooks for $repo_root"
