#!/bin/sh
# Copyright 2026 Packet Boats
# SPDX-License-Identifier: Apache-2.0
#
# Decides whether a workflow's longer jobs run, to save Actions minutes.
# Writes run=true or run=false to $GITHUB_OUTPUT (standard output outside
# CI) and the reason to the job summary. They run, except:
#
#   - on a draft pull request: only the quick checks run until it is marked
#     ready for review, so the lower pull requests of a stack cost little;
#   - on a pull request or push that changes only files matching SKIP_PATHS
#     (an extended regular expression for whole paths), unless FORCE is set;
#   - on a push of a commit that already passed every job in JOBS in this
#     workflow on a pull request. A fast-forward merge pushes the commit the
#     pull request tested, so running them again on main tests nothing new.
#     If no such run exists (a push that skipped the pull request, or one
#     tested only as a draft), they run.
#
# Anything this script cannot find out, such as a failed API call, makes
# the jobs run. Reads GitHub's API with GH_TOKEN, which needs actions: read
# and, for SKIP_PATHS, pull-requests: read. Environment: EVENT, DRAFT, PR,
# CHANGED (the pull request's changed_files), BEFORE (a push's previous
# commit), SKIP_PATHS, FORCE, JOBS, and GitHub's GITHUB_REPOSITORY,
# GITHUB_SHA, GITHUB_WORKFLOW_REF.
set -u
out=${GITHUB_OUTPUT:-/dev/stdout}
summary=${GITHUB_STEP_SUMMARY:-/dev/stderr}
api_url="${GITHUB_API_URL:-https://api.github.com}/repos/$GITHUB_REPOSITORY"

decide() { # true|false, reason
	echo "run=$1" >>"$out"
	echo "longer jobs run: $1 ($2)" >&2
	printf 'Longer jobs run: **%s**. %s\n' "$1" "$2" >>"$summary"
	exit 0
}

api() {
	curl -fsS --retry 3 --max-time 30 \
		-H "Authorization: Bearer ${GH_TOKEN:?}" \
		-H "Accept: application/vnd.github+json" \
		-H "X-GitHub-Api-Version: 2022-11-28" \
		"$api_url/$1"
}

# tested_run prints the id of a successful pull_request run of this
# workflow on GITHUB_SHA in which every job named in JOBS succeeded.
tested_run() {
	wf=${GITHUB_WORKFLOW_REF#*/*/}
	wf=${wf%%@*}
	# Filtered here, not with the API's status parameter, which has been
	# seen to leave out older runs.
	runs=$(api "actions/runs?head_sha=$GITHUB_SHA&event=pull_request&per_page=100") || return 1
	ids=$(printf '%s' "$runs" | jq -r --arg p "$wf" '.workflow_runs[] | select(.path == $p and .conclusion == "success") | .id') || return 1
	for id in $ids; do
		jobs=$(api "actions/runs/$id/jobs?per_page=100") || continue
		if printf '%s' "$jobs" | jq -e --arg want "$JOBS" '
			[.jobs[] | select(.conclusion == "success") | .name] as $ok
			| all(($want | split(" ") | map(select(. != "")))[]; . as $j | any($ok[]; . == $j))' >/dev/null; then
			echo "$id"
			return 0
		fi
	done
	return 1
}

# skippable prints the changed files and succeeds when the API answer on
# standard input lists at least one, every one matches SKIP_PATHS, and the
# list is complete (fewer than LIMIT files).
skippable() { # jq path to the file names, LIMIT
	files=$(jq -r "$1") || return 1
	n=$(printf '%s\n' "$files" | grep -c .)
	[ "$n" -ge 1 ] && [ "$n" -lt "$2" ] || return 1
	printf '%s\n' "$files" | grep -Evq "$SKIP_PATHS" && return 1
	printf '%s\n' "$files" | tr '\n' ' '
}

case ${EVENT:-} in
pull_request)
	[ "${DRAFT:-false}" = true ] &&
		decide false "This is a draft pull request, so only the quick checks run. Mark it ready for review to run the rest."
	[ -n "${FORCE:-}" ] && decide true "$FORCE"
	if [ -n "${SKIP_PATHS:-}" ] && [ "${CHANGED:-0}" -lt 100 ] &&
		files=$(api "pulls/${PR:?}/files?per_page=100" | skippable '.[].filename' 100); then
		decide false "This pull request changes only files these jobs don't use: $files"
	fi
	decide true "A pull request ready for review."
	;;
push)
	if [ -n "${JOBS:-}" ] && id=$(tested_run); then
		decide false "Commit $GITHUB_SHA already passed $JOBS on a pull request, in run $id."
	fi
	case ${BEFORE:-} in
	"" | *[!0-9a-f]* | 0000000000000000000000000000000000000000) ;;
	*)
		# The compare API lists at most 300 files.
		if [ -n "${SKIP_PATHS:-}" ] &&
			files=$(api "compare/$BEFORE...$GITHUB_SHA" | skippable '.files[]?.filename' 300); then
			decide false "This push changes only files these jobs don't use: $files"
		fi
		;;
	esac
	decide true "No pull request run passed ${JOBS:-these jobs} on commit $GITHUB_SHA."
	;;
*)
	decide true "Started by ${EVENT:-an unknown event}."
	;;
esac
