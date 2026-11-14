#!/usr/bin/env bash
# Run a shell command on the testbed instance over SSM and print its output.
# Usage: ./ssm-run.sh 'command' [timeout-seconds]
set -euo pipefail

DEFAULT_TIMEOUT_SECS=600
SEND_TIMEOUT_SECS=60
# Time SSM gets past the command's own timeout to report how it ended.
REPORT_GRACE_SECS=120
POLL_SECS=5

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ $# -ge 1 ] || { echo "usage: ./ssm-run.sh 'command' [timeout-seconds]" >&2; exit 2; }
cd "$(dirname "$0")"
set -a
# shellcheck source=/dev/null # .env is local and not in the repository
. ./.env
set +a

instance_id=$(aws cloudformation describe-stacks --stack-name "${TESTBED_STACK:-QontainKvmTestbed}" \
  --query "Stacks[0].Outputs[?OutputKey=='InstanceId'].OutputValue" --output text)
timeout_s=${2:-$DEFAULT_TIMEOUT_SECS}
err=$(mktemp)
trap 'rm -f "$err"' EXIT

params=$(python3 -c 'import json,sys; print(json.dumps({"commands":[sys.argv[1]],"executionTimeout":[sys.argv[2]]}))' "$1" "$timeout_s")
cmd_id=$(aws ssm send-command --instance-ids "$instance_id" --document-name AWS-RunShellScript \
  --timeout-seconds "$SEND_TIMEOUT_SECS" --parameters "$params" --query Command.CommandId --output text)

deadline=$((SECONDS + timeout_s + REPORT_GRACE_SECS))
while :; do
  if ! status=$(aws ssm get-command-invocation --command-id "$cmd_id" --instance-id "$instance_id" \
      --query Status --output text 2> "$err"); then
    # Right after send-command the invocation may not be registered yet.
    grep -q InvocationDoesNotExist "$err" || { cat "$err" >&2; exit 1; }
    status=Pending
  fi
  case "$status" in Pending | InProgress | Delayed) ;; *) break ;; esac
  [ "$SECONDS" -lt "$deadline" ] || die "gave up waiting for $cmd_id"
  sleep "$POLL_SECS"
done

aws ssm get-command-invocation --command-id "$cmd_id" --instance-id "$instance_id" \
  --query '[StandardOutputContent,StandardErrorContent]' --output text
echo "status=$status"
[ "$status" = Success ]
