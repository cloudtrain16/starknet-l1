#!/usr/bin/env bash
# Fails (exit 1) if PR $PR_NUMBER has a review thread opened by cursor[bot] that is unresolved,
# not outdated (GitHub marks a thread outdated once its anchored lines change), and Medium
# severity or higher (Bugbot puts "**<Severity> Severity**" in every finding body).
#
# Requires env: GH_TOKEN, OWNER, REPO, PR_NUMBER.
set -euo pipefail

: "${OWNER:?OWNER is required}"
: "${REPO:?REPO is required}"
: "${PR_NUMBER:?PR_NUMBER is required}"

query='
query($owner: String!, $repo: String!, $number: Int!, $after: String) {
  repository(owner: $owner, name: $repo) {
    pullRequest(number: $number) {
      reviewThreads(first: 100, after: $after) {
        pageInfo { hasNextPage endCursor }
        nodes {
          isResolved
          isOutdated
          comments(first: 1) {
            nodes { author { login } body url }
          }
        }
      }
    }
  }
}'

threads='[]'
after='null'
while :; do
  page=$(gh api graphql -f query="$query" -F owner="$OWNER" -F repo="$REPO" -F number="$PR_NUMBER" -F after="$after")
  # Fail closed: an unreadable PR must not count as "no findings".
  if [ "$(echo "$page" | jq -r '.data.repository.pullRequest // "null"')" = "null" ]; then
    echo "::error::Bugbot Gate could not read review threads for PR #$PR_NUMBER (null GraphQL response)."
    echo "$page" | jq -r '.errors[]?.message | "  graphql error: " + .' >&2 || true
    exit 1
  fi
  # Both arrays go through stdin: a large thread payload passed via --argjson exceeds the
  # per-argument size limit.
  threads=$(printf '%s\n%s\n' "$threads" "$(echo "$page" | jq '.data.repository.pullRequest.reviewThreads.nodes // []')" | jq -s '.[0] + .[1]')
  hasNext=$(echo "$page" | jq -r '.data.repository.pullRequest.reviewThreads.pageInfo.hasNextPage')
  after=$(echo "$page" | jq -r '.data.repository.pullRequest.reviewThreads.pageInfo.endCursor')
  [ "$hasNext" = "true" ] || break
done

blocking=$(echo "$threads" | jq '
  [ .[]
    | select(.isResolved == false and .isOutdated == false)
    # Exact GraphQL login of Cursor Bugbot. author can be null (deleted account), and a null
    # passed to test() aborts jq, so default both fields to "".
    | select((.comments.nodes[0].author.login // "") == "cursor")
    | select((.comments.nodes[0].body // "") | test("\\*\\*(Critical|High|Medium) Severity\\*\\*"))
  ]')

count=$(echo "$blocking" | jq 'length')
if [ "$count" -gt 0 ]; then
  echo "::error::$count unresolved Medium+ Cursor Bugbot finding(s) on PR #$PR_NUMBER."
  {
    echo "PR #$PR_NUMBER: $count unresolved Medium+ Cursor Bugbot finding(s):"
    echo "$blocking" | jq -r '.[] | "- " + ((.comments.nodes[0].body | try capture("### (?<title>.*)").title catch "finding") // "finding") + " — " + .comments.nodes[0].url'
    echo "Fix and resolve each thread, or reply with a NOT-A-BUG rationale and resolve it."
    echo "Resolving a thread does not rerun this check; rerun it afterwards (see AGENTS.md)."
  } >> "$GITHUB_STEP_SUMMARY"
  exit 1
fi

echo "No unresolved Medium+ Cursor Bugbot findings on PR #$PR_NUMBER." >> "$GITHUB_STEP_SUMMARY"
