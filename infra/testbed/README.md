# KVM testbed

CDK app for one nested-virtualization EC2 instance (`c8i.large` by default) used
to test the libkrun microVM backend. The instance sits in a private subnet with
no public IP and no inbound security group rules; access is SSM only. IMDSv2 is
required, the volume is encrypted, VPC flow logs are kept for a week, and the
artifacts bucket blocks public access, enforces TLS and expires objects after 7
days.

Account details live only in `.env` (gitignored):

```
AWS_PROFILE=<profile>
CDK_DEFAULT_ACCOUNT=<account id>
CDK_DEFAULT_REGION=us-east-1
AWS_REGION=us-east-1
```

```
uv venv .venv && uv pip install --python .venv/bin/python aws-cdk-lib constructs
./deploy.sh --plan     # synthesize and show the CloudFormation change set
./deploy.sh            # apply it
./ssm-run.sh 'ls -la /dev/kvm'
```

`deploy.sh` publishes assets and deploys through CloudFormation directly, so the
CDK CLI (npm) is not required. Tear down with
`aws cloudformation delete-stack --stack-name QontainKvmTestbed`.

On the instance, libkrun needs `glibc-static` to build its guest init, and
libkrunfw installs to `/usr/local/lib/x86_64-linux-gnu`, which must be on the
loader path.
