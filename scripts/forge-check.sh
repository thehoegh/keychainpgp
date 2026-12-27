#!/usr/bin/env bash
# Run the full check set (scripts/check.sh all) on macOS in the CI VM on The
# Forge, then post the result to GitHub as the commit status "forge/macos".
#
# Push the branch first: GitHub only accepts a status for a commit it has.
# The working tree must be clean, so the status belongs to exactly HEAD.
#
#   scripts/forge-check.sh          check HEAD in the VM
#   scripts/forge-check.sh --local  check HEAD on this Mac instead, no status
#
# The VM's SSH host comes from FORGE_CI_HOST or `git config forge.host`.
# Only check branches you trust: the VM runs their build scripts.
# Runs on the Bash 3.2 that ships with macOS.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

status_context="forge/macos"
remote_repo="ci/keychainpgp"
# The VM also runs other projects' checks. Build with fewer cores, without
# debug info (smaller target directory), and at low priority.
build_jobs=4

usage() {
  echo "Usage: scripts/forge-check.sh [--local]" >&2
  exit 2
}

local_run=false
case "${1:-}" in
  "") ;;
  --local) local_run=true ;;
  *) usage ;;
esac
[ $# -le 1 ] || usage

if [ -n "$(git status --porcelain)" ]; then
  echo "forge-check: the working tree has uncommitted changes; commit or stash them first" >&2
  exit 1
fi
sha="$(git rev-parse --verify HEAD)"

if [ "$local_run" = true ]; then
  exec ./scripts/check.sh all
fi

host="${FORGE_CI_HOST:-$(git config --get forge.host || true)}"
if [ -z "$host" ]; then
  echo "forge-check: no VM host configured" >&2
  echo "hint: git config forge.host <ssh-host>, or run with --local" >&2
  exit 1
fi

# owner/repo on GitHub, from origin's URL (SSH or HTTPS).
origin_url="$(git remote get-url origin)"
repo="$(printf '%s\n' "$origin_url" | sed -E 's#^(git@github\.com:|https://github\.com/)##; s#\.git$##')"
if ! [[ "$repo" =~ ^[^/]+/[^/]+$ ]]; then
  echo "forge-check: origin ($origin_url) is not a GitHub repository" >&2
  exit 1
fi

if ! command -v gh >/dev/null 2>&1; then
  echo "forge-check: gh is needed to post the result (https://cli.github.com)" >&2
  exit 1
fi
if ! gh api "repos/$repo/commits/$sha" --silent >/dev/null 2>&1; then
  echo "forge-check: GitHub ($repo) does not have commit $sha yet; push the branch first" >&2
  exit 1
fi

ssh_opts=(-o BatchMode=yes -o ConnectTimeout=10)
if ! ssh "${ssh_opts[@]}" "$host" true </dev/null >/dev/null 2>&1; then
  echo "forge-check: the VM ($host) did not answer" >&2
  echo "hint: scripts/forge-check.sh --local runs the checks on this Mac" >&2
  exit 1
fi
if ! ssh "${ssh_opts[@]}" "$host" "test -d $remote_repo/.git" </dev/null; then
  echo "forge-check: ~/$remote_repo is missing in the VM" >&2
  exit 1
fi

post_status() {
  # state, description
  gh api --method POST "repos/$repo/statuses/$sha" \
    -f state="$1" -f context="$status_context" -f description="$2" \
    --silent >/dev/null ||
    echo "forge-check: could not post the $status_context status" >&2
}

ref="refs/forge-check/$sha"
drop_ref() {
  ssh "${ssh_opts[@]}" "$host" "git -C $remote_repo update-ref -d $ref" </dev/null >/dev/null 2>&1 || true
}

if ! git push -q "$host:$remote_repo" "$sha:$ref"; then
  echo "forge-check: could not send $sha to $host" >&2
  exit 1
fi

# Runs in the VM. One check at a time per checkout; the ref is removed after.
# shellcheck disable=SC2016 # expanded in the VM, not here
remote_script='set -euo pipefail
sha="$1" jobs="$2" ref="$3"
trap "git update-ref -d \"$ref\" 2>/dev/null || true" EXIT
git checkout -q --force --detach "$sha"
git clean -q -ffd
export PATH="$HOME/.cargo/bin:/opt/homebrew/opt/node@22/bin:/opt/homebrew/bin:$PATH"
for tool in cargo node; do
  command -v "$tool" >/dev/null 2>&1 || { echo "forge-check: $tool is missing in the VM" >&2; exit 1; }
done
export CARGO_BUILD_JOBS="$jobs" CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
echo "forge-check: $(git rev-parse --short HEAD) on $(hostname -s), macOS $(sw_vers -productVersion), $(rustc --version), node $(node --version)"
nice -n 10 ./scripts/check.sh all'

post_status pending "Running on macOS in The Forge"
started=$SECONDS
remote_cmd="cd $remote_repo && /usr/bin/lockf -k .git/forge-check.lock /bin/bash -c $(printf '%q' "$remote_script") forge-check $sha $build_jobs $ref"
if ssh "${ssh_opts[@]}" -o ServerAliveInterval=30 "$host" "$remote_cmd" </dev/null; then
  rc=0
else
  rc=$?
fi
drop_ref
elapsed=$((SECONDS - started))

if [ "$rc" -eq 0 ]; then
  post_status success "Passed on macOS in ${elapsed}s"
  echo "forge-check: checks passed in $host (${elapsed}s)"
  exit 0
fi
if [ "$rc" -eq 255 ]; then
  post_status error "Lost the connection to the VM"
  echo "forge-check: lost the connection to $host during the checks" >&2
  exit 1
fi
post_status failure "Failed on macOS (exit $rc)"
echo "forge-check: checks failed in $host (exit $rc). The output above is from the VM." >&2
exit "$rc"
