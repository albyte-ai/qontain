#!/usr/bin/env bash
# Run a shell command on the testbed instance over SSM and print its output.
# Usage: ./ssm-run.sh 'command' [timeout-seconds]
set -euo pipefail
cd "$(dirname "$0")"
set -a; . ./.env; set +a

instance_id=$(aws cloudformation describe-stacks --stack-name "${TESTBED_STACK:-QontainKvmTestbed}" \
  --query "Stacks[0].Outputs[?OutputKey=='InstanceId'].OutputValue" --output text)
timeout_s=${2:-600}

params=$(python3 -c 'import json,sys; print(json.dumps({"commands":[sys.argv[1]],"executionTimeout":[sys.argv[2]]}))' "$1" "$timeout_s")
cmd_id=$(aws ssm send-command --instance-ids "$instance_id" --document-name AWS-RunShellScript \
  --timeout-seconds 60 --parameters "$params" --query Command.CommandId --output text)

deadline=$((SECONDS + timeout_s + 120))
while :; do
  if ! status=$(aws ssm get-command-invocation --command-id "$cmd_id" --instance-id "$instance_id" \
      --query Status --output text 2>/tmp/ssm-run.err); then
    # Right after send-command the invocation may not be registered yet.
    grep -q InvocationDoesNotExist /tmp/ssm-run.err || { cat /tmp/ssm-run.err >&2; exit 1; }
    status=Pending
  fi
  case "$status" in Pending|InProgress|Delayed) ;; *) break ;; esac
  if [ "$SECONDS" -ge "$deadline" ]; then
    echo "gave up waiting for $cmd_id" >&2
    exit 1
  fi
  sleep 5
done

aws ssm get-command-invocation --command-id "$cmd_id" --instance-id "$instance_id" \
  --query '[StandardOutputContent,StandardErrorContent]' --output text
echo "status=$status"
[ "$status" = Success ]
