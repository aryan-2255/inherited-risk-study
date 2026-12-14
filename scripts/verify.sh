#!/bin/sh
# Rebuild the results that need no extra tools from the cached API answers in
# data/raw, then check that nothing changed. A new file under data/raw means a
# script had to go online, so that counts as a failure too.
set -e
cd "$(dirname "$0")/.."
uv run python -m unittest discover -s tests -t .
uv run scripts/analyze.py 7 4 > /dev/null
uv run scripts/deeper.py > /dev/null
uv run scripts/action_versions.py > /dev/null
uv run scripts/action_commits.py > /dev/null
uv run scripts/check_links.py > /dev/null
if [ -n "$(git status --porcelain results data)" ]; then
    git status --short results data
    echo "results differ from the committed ones"
    exit 1
fi
echo "results match the committed ones"
