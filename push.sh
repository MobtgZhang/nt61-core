#!/usr/bin/env bash
set -euo pipefail

# Review the proposed local commits with `bash push.sh --preview`.
# Use `bash push.sh --commit` to create those commits locally.
# This script never pushes to a remote.

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

mode=${1:---preview}
(( $# <= 1 )) || die "Usage: bash push.sh [--preview|--commit]"
case "$mode" in
    --preview|--commit) ;;
    *) die "Usage: bash push.sh [--preview|--commit]" ;;
esac

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
[[ $(git rev-parse --show-prefix) == '' ]] || die "Run this script from the repository root."
git diff --cached --quiet -- || die "The Git index already contains staged changes."

is_in_scope() {
    local path=$1
    case "$path" in
        reports|reports/*|references|references/*|target/*|build/*|dist/*|\
        scripts/fixtures/*|docs/desktop/baselines/*|scripts/firmware/*|\
        *.fd|*.log|*.tmp|*.mp3|*.iso|*.img|*.qcow2|*.raw)
            return 1
            ;;
        Cargo.toml|Cargo.lock|README.md|Makefile|.gitignore|push.sh|crates/*|docs/*|scripts/*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

group_for() {
    local path=$1
    case "$path" in
        Cargo.toml|Cargo.lock) printf '%s' 'workspace' ;;
        README.md|Makefile|.gitignore|push.sh) printf '%s' 'project documentation and build' ;;
        crates/*) printf 'crate %s' "${path#crates/}" | cut -d/ -f1 ;;
        docs/*) printf 'documentation %s' "${path#docs/}" | cut -d/ -f1 ;;
        scripts/*) printf '%s' 'scripts and verification' ;;
        *) return 1 ;;
    esac
}

declare -A group_paths=()
while IFS= read -r -d '' path; do
    is_in_scope "$path" || continue
    group=$(group_for "$path")
    group_paths["$group"]+="$path"$'\n'
done < <(git diff --name-only -z --)

while IFS= read -r -d '' path; do
    is_in_scope "$path" || continue
    group=$(group_for "$path")
    group_paths["$group"]+="$path"$'\n'
done < <(git ls-files --others --exclude-standard -z)

groups=$(printf '%s\n' "${!group_paths[@]}" | sed '/^$/d' | LC_ALL=C sort)
[[ -n "$groups" ]] || die "No in-scope source changes were found."

subject_for() {
    case "$1" in
        workspace) printf '%s' 'Update workspace dependency metadata' ;;
        'project documentation and build') printf '%s' 'Update project guidance and build entry points' ;;
        'crate '*) printf 'Update %s implementation and tests' "${1#crate }" ;;
        'documentation '*) printf 'Update %s documentation' "${1#documentation }" ;;
        'scripts and verification') printf '%s' 'Update build and verification scripts' ;;
        *) die "Unknown commit group: $1" ;;
    esac
}

make_message() {
    local group_name=$1 path
    local subject
    subject=$(subject_for "$group_name")
    printf '%s\n\n' "$subject"
    while IFS= read -r path; do
        if [[ -n "$path" ]]; then
            printf '%s\n' "- $path"
        fi
    done <<< "${group_paths[$group_name]}"
}

while IFS= read -r group; do
    [[ -n "$group" ]] || continue
    message=$(make_message "$group")
    if [[ "$mode" == --preview ]]; then
        printf '%s\n\n' "$message"
        continue
    fi

    mapfile -t paths < <(printf '%s' "${group_paths[$group]}" | sed '/^$/d' | LC_ALL=C sort -u)
    git --literal-pathspecs add -- "${paths[@]}"
    staged=$(git -c core.quotePath=false diff --cached --name-only --no-renames -- | LC_ALL=C sort)
    expected=$(printf '%s\n' "${paths[@]}" | LC_ALL=C sort)
    [[ "$staged" == "$expected" ]] || die "Staged paths differ from the plan for $group. Inspect git status."
    printf '%s\n' "$message" | git commit --cleanup=verbatim --file=-
done <<< "$groups"
