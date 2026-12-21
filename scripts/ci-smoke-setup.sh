#!/usr/bin/env bash
# Installs the test-only tools for the deployment smoke on a GitHub-hosted Ubuntu runner (issue #20).
#
#   - libnss3-tools provides certutil, which the HTTPS mode needs to trust its own local CA.
#   - playwright is pinned to exactly 1.62.1 in a fresh directory under RUNNER_TEMP. It is
#     installed with --ignore-scripts, and it is never added to the repository.
#   - Chrome: the runner's google-chrome is used when present. Otherwise the pinned Playwright
#     Chromium is installed.
#
# It exports NODE_PATH and HATID_SMOKE_CHROME to later steps through GITHUB_ENV. It prints no
# environment values and no command traces.
set -euo pipefail

: "${RUNNER_TEMP:?RUNNER_TEMP is required}"
: "${GITHUB_ENV:?GITHUB_ENV is required}"

PLAYWRIGHT_VERSION=1.62.1

sudo apt-get update -qq >/dev/null
sudo apt-get install -y -qq --no-install-recommends libnss3-tools >/dev/null

dir="$(mktemp -d "$RUNNER_TEMP/hatid-smoke-node.XXXXXXXX")"
chmod 0700 "$dir"
cd "$dir"
printf '{\n  "name": "hatid-smoke-node",\n  "private": true\n}\n' > package.json
npm install --ignore-scripts --no-audit --no-fund --save-exact "playwright@$PLAYWRIGHT_VERSION" >/dev/null

installed="$(node -p "require('playwright/package.json').version")"
if [ "$installed" != "$PLAYWRIGHT_VERSION" ]; then
    echo "setup: playwright is $installed, expected $PLAYWRIGHT_VERSION" >&2
    exit 1
fi

if chrome="$(command -v google-chrome)" && [ -x "$chrome" ]; then
    echo "setup: using the runner's google-chrome"
else
    ./node_modules/.bin/playwright install --with-deps chromium >/dev/null
    chrome="$(node -p "require('playwright').chromium.executablePath()")"
    echo "setup: using the pinned Playwright Chromium"
fi
if [ ! -x "$chrome" ]; then
    echo "setup: no executable browser found" >&2
    exit 1
fi

{
    echo "NODE_PATH=$dir/node_modules"
    echo "HATID_SMOKE_CHROME=$chrome"
} >> "$GITHUB_ENV"
echo "setup: playwright $installed ready"
