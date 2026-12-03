#!/usr/bin/env bash
# Wait for the two review apps on a PR's source commit, including when called by the merge queue.
set -euo pipefail
: "${HEAD_SHA:?PR head SHA required}"
: "${PR_NUMBER:?PR number required}"

check_runs_file=$(mktemp)
reviews_file=$(mktemp)
trap 'rm -f "$check_runs_file" "$reviews_file"' EXIT

# A failed poll (network, rate limit) is retried on the next one; this many in a row fail the gate.
max_failed_polls=5
failed_polls=0
while :; do
  # filter=all: the default (latest) can hide a re-review in progress behind an older completed run.
  if ! gh api --paginate --jq '.check_runs[]' \
    "repos/$GITHUB_REPOSITORY/commits/$HEAD_SHA/check-runs?filter=all&per_page=100" \
    > "$check_runs_file" ||
    ! gh api --paginate --jq '.[]' \
      "repos/$GITHUB_REPOSITORY/pulls/$PR_NUMBER/reviews?per_page=100" > "$reviews_file"; then
    failed_polls=$((failed_polls + 1))
    if ((failed_polls >= max_failed_polls)); then
      echo "::error::Reading the reviews of $HEAD_SHA failed $failed_polls times in a row."
      exit 1
    fi
    echo "::warning::Reading the reviews of $HEAD_SHA failed ($failed_polls of $max_failed_polls); retrying."
    sleep 30
    continue
  fi
  failed_polls=0
  states=$(jq -rn --arg sha "$HEAD_SHA" \
    --slurpfile runs "$check_runs_file" --slurpfile reviews "$reviews_file" '
    # The newest check run of an app on this commit: "waiting" until it completes, "reviewed" when
    # it succeeded or was neutral with the completion message, or was skipped or neutral with a
    # summary matching $skip, and "blocked" otherwise.
    def check($name; $app; $message; $skip):
      ($runs | map(select(.head_sha == $sha and .name == $name and .app.id == $app)) | max_by(.id))
        as $run
      | if $run == null or $run.status != "completed" then "waiting"
        elif (($run.conclusion == "success" or $run.conclusion == "neutral")
              and (($run.output.summary // "") | test($message))) then "reviewed"
        elif (($run.conclusion == "skipped" or $run.conclusion == "neutral")
              and (($run.output.summary // "") | test($skip))) then "reviewed"
        else "blocked" end;
    # Starky (app 5132634, starky-lib-bot) does not always post its check run, but it always
    # submits a PR review on the commit it read. It skips a commit whose changes it has already
    # reviewed, which leaves that earlier review standing.
    (if any($reviews[]; .user.login == "starky-lib-bot[bot]" and .commit_id == $sha)
     then "reviewed"
     else check("Starky"; 5132634; "^Starky posted its review of this commit\\.$";
                "^Starky did not review this commit \\(`no_new_changes`\\)\\.$") end) as $starky
    # Both apps can report neutral for findings. Bugbot also reports neutral for skips. The one
    # skip that counts is of a commit that changes no file since the last review Bugbot gave the
    # PR, as after a rebase: that review stands, and its unresolved findings still block. Match
    # the messages; unknown formats require inspection.
    | [$starky,
       check("Cursor Bugbot"; 1210556;
             "(?:^|\n)\\*\\*Final Result:\\*\\* Bugbot completed review\\b";
             "(?:^|\n)\\*\\*Final Result:\\*\\* Bugbot skipped this commit because no file changed since the last review\\.(?:\n|$)")]
    | @tsv')
  read -r starky bugbot <<< "$states"
  echo "PR #$PR_NUMBER at $HEAD_SHA: Starky=$starky, Cursor Bugbot=$bugbot"
  if [[ $starky == reviewed && $bugbot == reviewed ]]; then exit 0; fi
  if [[ $starky == blocked || $bugbot == blocked ]]; then
    echo "::error::A review did not complete. Inspect the app check, request a fresh review on this commit, and rerun Bugbot Gate."
    exit 1
  fi
  sleep 30
done
