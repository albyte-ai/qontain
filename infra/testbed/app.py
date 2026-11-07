"""KVM testbed for the qontain microVM backend.

A single nested-virtualization EC2 instance in a private subnet. There is no
public IP and no inbound rule; the only way in is SSM Session Manager / Run
Command. Account and region come from the environment, never from this file.
"""

import os

import aws_cdk as cdk
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_iam as iam
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from constructs import Construct

INSTANCE_TYPE = os.environ.get("TESTBED_INSTANCE_TYPE", "c8i.large")
# EC2 offers nested virtualization only on these; other KVM hosts must be
# bare metal (e.g. c7g.metal for Graviton, c6a.metal for AMD).
NESTED_VIRT_FAMILIES = {"c8i", "m8i", "r8i", "c8i-flex", "m8i-flex", "r8i-flex"}
# EC2 Mac instances run macOS on a Dedicated Host (24-hour minimum).
MAC = INSTANCE_TYPE.startswith("mac")
MACOS_AMI_PARAMETER = "/aws/service/ec2-macos/sequoia/arm64_mac/latest/image_id"
STACK_NAME = os.environ.get("TESTBED_STACK", "QontainMacTestbed" if MAC else "QontainKvmTestbed")
VOLUME_GIB = 40
# The macOS AMI's root snapshot is 100 GiB.
MAC_VOLUME_GIB = 150
AVAILABILITY_ZONE = os.environ.get("TESTBED_AZ", "us-east-1a")
# Customer-managed policies the account requires on every instance role, by
# name with path (comma-separated), e.g. for host monitoring.
EXTRA_INSTANCE_POLICIES = [
    p.strip() for p in os.environ.get("TESTBED_INSTANCE_POLICIES", "").split(",") if p.strip()
]


class TestbedStack(cdk.Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        vpc = ec2.Vpc(
            self,
            "Vpc",
            ip_addresses=ec2.IpAddresses.cidr("10.42.0.0/24"),
            availability_zones=[AVAILABILITY_ZONE],
            nat_gateways=1,
            restrict_default_security_group=True,
            subnet_configuration=[
                ec2.SubnetConfiguration(
                    name="nat",
                    subnet_type=ec2.SubnetType.PUBLIC,
                    cidr_mask=28,
                    map_public_ip_on_launch=False,
                ),
                ec2.SubnetConfiguration(
                    name="private",
                    subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS,
                    cidr_mask=26,
                ),
            ],
        )

        flow_log_group = logs.LogGroup(
            self,
            "FlowLogs",
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )
        vpc.add_flow_log(
            "FlowLog",
            destination=ec2.FlowLogDestination.to_cloud_watch_logs(flow_log_group),
            traffic_type=ec2.FlowLogTrafficType.ALL,
        )

        sg = ec2.SecurityGroup(
            self,
            "InstanceSg",
            vpc=vpc,
            description="qontain testbed: no inbound, HTTPS/HTTP egress only",
            allow_all_outbound=False,
        )
        sg.add_egress_rule(ec2.Peer.any_ipv4(), ec2.Port.tcp(443), "HTTPS egress")
        sg.add_egress_rule(ec2.Peer.any_ipv4(), ec2.Port.tcp(80), "HTTP egress for OS package mirrors")

        role = iam.Role(
            self,
            "InstanceRole",
            assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("AmazonSSMManagedInstanceCore"),
                *(
                    iam.ManagedPolicy.from_managed_policy_name(self, f"ExtraPolicy{i}", name)
                    for i, name in enumerate(EXTRA_INSTANCE_POLICIES)
                ),
            ],
        )

        instance_type = ec2.InstanceType(INSTANCE_TYPE)
        instance = ec2.Instance(
            self,
            "Instance",
            vpc=vpc,
            vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS),
            instance_type=instance_type,
            machine_image=ec2.MachineImage.from_ssm_parameter(MACOS_AMI_PARAMETER)
            if MAC
            else ec2.MachineImage.latest_amazon_linux2023(
                cpu_type=ec2.AmazonLinuxCpuType.ARM_64
                if instance_type.architecture == ec2.InstanceArchitecture.ARM_64
                else ec2.AmazonLinuxCpuType.X86_64
            ),
            security_group=sg,
            role=role,
            associate_public_ip_address=False,
            ssm_session_permissions=False,
            block_devices=[
                ec2.BlockDevice(
                    device_name="/dev/sda1" if MAC else "/dev/xvda",
                    volume=ec2.BlockDeviceVolume.ebs(
                        MAC_VOLUME_GIB if MAC else VOLUME_GIB,
                        volume_type=ec2.EbsDeviceVolumeType.GP3,
                        encrypted=True,
                        delete_on_termination=True,
                    ),
                )
            ],
        )

        # The Instance L2 has no nested-virtualization knob; CloudFormation only
        # exposes it on launch templates. Instance.require_imdsv2 is not used
        # because it attaches its own launch template, which this one replaces.
        nested_virt = ec2.CfnLaunchTemplate(
            self,
            "NestedVirtTemplate",
            launch_template_data=ec2.CfnLaunchTemplate.LaunchTemplateDataProperty(
                cpu_options=ec2.CfnLaunchTemplate.CpuOptionsProperty()
                if INSTANCE_TYPE.split(".")[0] in NESTED_VIRT_FAMILIES
                else None,
                metadata_options=ec2.CfnLaunchTemplate.MetadataOptionsProperty(
                    http_tokens="required",
                    http_put_response_hop_limit=1,
                    http_endpoint="enabled",
                ),
            ),
        )
        if INSTANCE_TYPE.split(".")[0] in NESTED_VIRT_FAMILIES:
            nested_virt.add_property_override(
                "LaunchTemplateData.CpuOptions.NestedVirtualization", "enabled"
            )
        cfn_instance: ec2.CfnInstance = instance.node.default_child
        cfn_instance.launch_template = ec2.CfnInstance.LaunchTemplateSpecificationProperty(
            launch_template_id=nested_virt.ref,
            version=nested_virt.attr_latest_version_number,
        )
        if MAC:
            # Retained: AWS refuses to release a Mac host within 24 hours of
            # allocation, which would fail the stack delete. Release it with
            # `aws ec2 release-hosts` once the 24 hours have passed.
            host = ec2.CfnHost(
                self,
                "MacHost",
                instance_type=INSTANCE_TYPE,
                availability_zone=AVAILABILITY_ZONE,
                auto_placement="off",
            )
            host.apply_removal_policy(cdk.RemovalPolicy.RETAIN)
            cfn_instance.add_property_override("Tenancy", "host")
            cfn_instance.add_property_override("HostId", host.ref)
            cdk.CfnOutput(self, "MacHostId", value=host.ref)

        artifacts = s3.Bucket(
            self,
            "Artifacts",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
            lifecycle_rules=[s3.LifecycleRule(expiration=cdk.Duration.days(7))],
            removal_policy=cdk.RemovalPolicy.DESTROY,
            auto_delete_objects=True,
        )
        artifacts.grant_read(role)

        cdk.CfnOutput(self, "InstanceId", value=instance.instance_id)
        cdk.CfnOutput(self, "ArtifactsBucket", value=artifacts.bucket_name)


app = cdk.App()
env = cdk.Environment(
    account=os.environ["CDK_DEFAULT_ACCOUNT"],
    region=os.environ.get("CDK_DEFAULT_REGION", "us-east-1"),
)
stack = TestbedStack(app, STACK_NAME, env=env)
cdk.Tags.of(stack).add("project", "qontain-testbed")
app.synth()
