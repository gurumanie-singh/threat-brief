#!/usr/bin/env bash
# Put a finished build in place, then commit data/ and docs/ and push them.
# Fails loudly: a push that does not go through must not look like a success.
#   publish.sh LABEL FOLDER     the folder holds the new data/ and docs/
set -euo pipefail

rm -rf data docs
cp -R "$2/data" "$2/docs" .

git config user.name "github-actions[bot]"
git config user.email "github-actions[bot]@users.noreply.github.com"
git add --all data docs

if git diff --cached --quiet; then
  echo "Nothing changed"
  exit 0
fi

git commit --quiet -m "$1, $(date -u '+%Y-%m-%d %H:%M UTC')"

for attempt in 1 2 3; do
  if git push --quiet; then
    echo "Published"
    exit 0
  fi
  echo "Push $attempt was rejected, picking up newer commits"
  if ! git pull --quiet --rebase; then
    git rebase --abort || true
    echo "::error::Could not combine with newer commits. The next run starts fresh."
    exit 1
  fi
done
echo "::error::Could not push after 3 tries"
exit 1
