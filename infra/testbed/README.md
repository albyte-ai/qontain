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
# Optional: policies your account requires on instance roles
TESTBED_INSTANCE_POLICIES=<path/name>,<path/name>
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

`provision.sh` installs libkrun and Rust on a fresh instance; build qontain
there from a clone with `scripts/build-from-source.sh` (what
`./install.sh --from-source` runs), not the release installer, so the
checks run against the code under test.

On the instance, libkrun needs `glibc-static` to build its guest init, and
libkrunfw installs to `/usr/local/lib/x86_64-linux-gnu`, which must be on the
loader path.

`TESTBED_INSTANCE_TYPE=mac2.metal TESTBED_STACK=QontainMacTestbed ./deploy.sh`
deploys a macOS host instead (a Dedicated Host, billed for at least 24 hours,
kept on stack deletion and released by hand). EC2 Mac hosts need the account
to be allowlisted; without that, allocation fails with
`UnsupportedHostConfiguration` in every zone.
