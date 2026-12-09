#!/bin/sh
# Check the release commit, then build its candidate: the checks for a push
# to main (tests/check-all.sh) on this worktree's HEAD, then candidate.sh from
# the same commit. One after the other, because the release build's load can
# make a timed check in check-all fail. Each writes its own
# log; a failed check stops before the build, and the tree must still be
# clean afterwards. The candidate then gets the record of the passing
# check-all run that publish.sh requires.
# Usage, from the root of a worktree whose HEAD is the release commit:
#   sh .agents/skills/release/prepare.sh
set -u

fail() {
    printf 'FAILED: %s\n' "$*" >&2
    exit 1
}

[ -f gui/macos/Info.plist ] || fail 'run this from the repository root'
[ -f .git ] || fail 'run this in a git worktree'
: "${TMPDIR:?Set TMPDIR to a scratch folder with no symbolic link in its path}"
[ "$(cd "$TMPDIR" && pwd -P)" = "${TMPDIR%/}" ] || fail 'TMPDIR must have no symbolic link in its path'
status=$(git status --porcelain) || fail 'git status failed'
[ -z "$status" ] || fail 'commit the release first; the checks run on the exact commit'
COMMIT=$(git rev-parse HEAD) || fail 'git rev-parse HEAD failed'
LOGS=$(mktemp -d "${TMPDIR%/}/prepare-$(git rev-parse --short HEAD).XXXXXX") || exit 1
unchanged() {
    head=$(git rev-parse HEAD) || fail 'git rev-parse HEAD failed'
    [ "$head" = "$COMMIT" ] || fail 'HEAD moved during the checks'
    status=$(git status --porcelain) || fail 'git status failed'
    [ -z "$status" ] || fail 'the tree changed during the checks'
}

printf 'Commit: %s\n' "$COMMIT"
printf '%s\n' 'window: the sample window check runs in a headless macOS guest'
if sh tests/check-all.sh > "$LOGS/check-all.log" 2>&1; then checks=0; else checks=$?; fi
grep -E '^[a-z0-9.-]+: (exit|skipped)' "$LOGS/check-all.log"
printf 'check-all: exit %s (%s)\n' "$checks" "$LOGS/check-all.log"
unchanged
[ "$checks" -eq 0 ] || fail 'a check failed, so no candidate was built'

if sh "$(dirname "$0")/candidate.sh" "$COMMIT" > "$LOGS/candidate.log" 2>&1; then build=0; else build=$?; fi
printf 'candidate: exit %s (%s)\n' "$build" "$LOGS/candidate.log"
unchanged
[ "$build" -eq 0 ] || fail 'the candidate build failed'
CAND=$(sed -n 's/^Candidate: //p' "$LOGS/candidate.log")
read -r built _ < "$CAND/commit" && [ "$built" = "$COMMIT" ] || fail "the candidate is not of $COMMIT"
cp "$LOGS/check-all.log" "$CAND/check-all.log" || fail 'could not copy the check-all log into the candidate'
printf '%s passed\n' "$COMMIT" > "$CAND/check-all" || fail 'could not record the check-all run in the candidate'
grep -E '^(Candidate|Commit|Disk image|Zip|SHA-256|DMG SHA-256):' "$LOGS/candidate.log"
