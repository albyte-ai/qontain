#!/usr/bin/env bash
# Synthesize the CDK app, publish its file assets, and deploy through a
# CloudFormation change set. The CDK CLI is not used because npm is blocked
# on the dev desktop.
# Usage: ./deploy.sh            create + execute a change set
#        ./deploy.sh --plan     create the change set and print it only
set -euo pipefail

case "${1:-}" in
  "" | --plan) ;;
  *) echo "usage: ./deploy.sh [--plan]" >&2; exit 2 ;;
esac
cd "$(dirname "$0")"
set -a
# shellcheck source=/dev/null # .env is local and not in the repository
. ./.env
set +a
stack=${TESTBED_STACK:-QontainKvmTestbed}

rm -rf cdk.out
CDK_OUTDIR=cdk.out .venv/bin/python app.py

python3 - "$CDK_DEFAULT_ACCOUNT" "$CDK_DEFAULT_REGION" "$stack" <<'EOF'
import json, os, shutil, subprocess, sys, tempfile
account, region, stack = sys.argv[1:]
manifest = json.load(open(f"cdk.out/{stack}.assets.json"))
for asset in manifest["files"].values():
    src = asset["source"]
    if src["path"].endswith(".template.json"):
        continue
    for dest in asset["destinations"].values():
        bucket = dest["bucketName"].replace("${AWS::AccountId}", account).replace("${AWS::Region}", region)
        key = dest["objectKey"]
        exists = subprocess.run(["aws", "s3api", "head-object", "--bucket", bucket, "--key", key],
                                capture_output=True).returncode == 0
        if exists:
            continue
        path = os.path.join("cdk.out", src["path"])
        with tempfile.TemporaryDirectory() as tmp:
            upload = path
            if src.get("packaging") == "zip":
                upload = shutil.make_archive(os.path.join(tmp, "asset"), "zip", path)
            subprocess.run(["aws", "s3", "cp", "--quiet", upload, f"s3://{bucket}/{key}"], check=True)
        print(f"published {key}")
EOF

aws cloudformation deploy --stack-name "$stack" \
  --template-file "cdk.out/$stack.template.json" \
  --capabilities CAPABILITY_IAM --tags project=qontain-testbed \
  --no-execute-changeset >/dev/null

change_set=$(aws cloudformation list-change-sets --stack-name "$stack" \
  --query "Summaries[?ExecutionStatus=='AVAILABLE'] | [0].ChangeSetId" --output text)
aws cloudformation describe-change-set --change-set-name "$change_set" \
  --query 'Changes[].ResourceChange.[Action,LogicalResourceId,ResourceType,Replacement]' --output text

if [ "${1:-}" = "--plan" ]; then
  echo "plan only: change set left unexecuted"
  exit 0
fi

# A stack still in REVIEW_IN_PROGRESS is being created by this change set.
stack_status=$(aws cloudformation describe-stacks --stack-name "$stack" \
  --query 'Stacks[0].StackStatus' --output text)
aws cloudformation execute-change-set --change-set-name "$change_set"
if [ "$stack_status" = REVIEW_IN_PROGRESS ]; then
  aws cloudformation wait stack-create-complete --stack-name "$stack"
else
  aws cloudformation wait stack-update-complete --stack-name "$stack"
fi
aws cloudformation describe-stacks --stack-name "$stack" --query 'Stacks[0].[StackStatus,Outputs]' --output text
