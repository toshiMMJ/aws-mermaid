"""moto で検証用の AWS 環境を組み立てるフィクスチャ。

構成:
  Internet -> ALB (public-a/c, alb-sg: 443 from 0.0.0.0/0)
           -> TG web-tg (HTTP:80) -> EC2 web-1 (private-a, web-sg: 80 from alb-sg)
  EC2 web-1 -> RDS app-db (private-a, db-sg: 3306 from web-sg / lambda-sg)
  Lambda worker (VPC, lambda-sg) -> RDS app-db
  private サブネット -> NAT (public-a) -> IGW
"""

from __future__ import annotations

import io
import json
import zipfile
from typing import Dict

import boto3
import pytest
from moto import mock_aws

REGION = "ap-northeast-1"
AZ_A = f"{REGION}a"
AZ_C = f"{REGION}c"


@pytest.fixture
def session(monkeypatch):
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SECURITY_TOKEN": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": REGION,
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    with mock_aws():
        yield boto3.Session(region_name=REGION)


def _tag(ec2, rid: str, name: str) -> None:
    ec2.create_tags(Resources=[rid], Tags=[{"Key": "Name", "Value": name}])


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(event, context):\n    return 'ok'\n")
    return buf.getvalue()


@pytest.fixture
def env(session) -> Dict[str, str]:
    ec2 = session.client("ec2")
    elbv2 = session.client("elbv2")
    rds = session.client("rds")
    iam = session.client("iam")
    lam = session.client("lambda")

    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    _tag(ec2, vpc, "main-vpc")

    def subnet(cidr: str, az: str, name: str) -> str:
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az)["Subnet"]["SubnetId"]
        _tag(ec2, sid, name)
        return sid

    pub_a = subnet("10.0.0.0/24", AZ_A, "public-a")
    pub_c = subnet("10.0.1.0/24", AZ_C, "public-c")
    priv_a = subnet("10.0.10.0/24", AZ_A, "private-a")
    priv_c = subnet("10.0.11.0/24", AZ_C, "private-c")

    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    alloc = ec2.allocate_address(Domain="vpc")["AllocationId"]
    nat = ec2.create_nat_gateway(SubnetId=pub_a, AllocationId=alloc)["NatGateway"]["NatGatewayId"]

    rt_pub = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rt_pub, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    rt_priv = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rt_priv, DestinationCidrBlock="0.0.0.0/0", NatGatewayId=nat)
    for sid in (pub_a, pub_c):
        ec2.associate_route_table(RouteTableId=rt_pub, SubnetId=sid)
    for sid in (priv_a, priv_c):
        ec2.associate_route_table(RouteTableId=rt_priv, SubnetId=sid)

    def sg(name: str) -> str:
        return ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]

    sg_alb, sg_web, sg_db, sg_lambda = sg("alb-sg"), sg("web-sg"), sg("db-sg"), sg("lambda-sg")
    ec2.authorize_security_group_ingress(GroupId=sg_alb, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    ec2.authorize_security_group_ingress(GroupId=sg_web, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "UserIdGroupPairs": [{"GroupId": sg_alb}]},
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
         "IpRanges": [{"CidrIp": "203.0.113.0/24", "Description": "office"}]}])
    ec2.authorize_security_group_ingress(GroupId=sg_db, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306,
         "UserIdGroupPairs": [{"GroupId": sg_web}, {"GroupId": sg_lambda}]}])

    assume = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": ["ec2.amazonaws.com", "lambda.amazonaws.com"]}}]})
    role_arn = iam.create_role(RoleName="web-role", AssumeRolePolicyDocument=assume)["Role"]["Arn"]
    iam.create_instance_profile(InstanceProfileName="web-profile")
    iam.add_role_to_instance_profile(InstanceProfileName="web-profile", RoleName="web-role")

    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    web = ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=priv_a,
        SecurityGroupIds=[sg_web], IamInstanceProfile={"Name": "web-profile"},
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web-1"}]}],
    )["Instances"][0]["InstanceId"]

    alb = elbv2.create_load_balancer(Name="web-alb", Subnets=[pub_a, pub_c], SecurityGroups=[sg_alb],
                                     Scheme="internet-facing", Type="application")["LoadBalancers"][0]
    tg = elbv2.create_target_group(Name="web-tg", Protocol="HTTP", Port=80, VpcId=vpc,
                                   TargetType="instance")["TargetGroups"][0]["TargetGroupArn"]
    elbv2.register_targets(TargetGroupArn=tg, Targets=[{"Id": web}])
    elbv2.create_listener(LoadBalancerArn=alb["LoadBalancerArn"], Protocol="HTTP", Port=80,
                          DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}])

    rds.create_db_subnet_group(DBSubnetGroupName="db-subnets", DBSubnetGroupDescription="db",
                               SubnetIds=[priv_a, priv_c])
    db = rds.create_db_instance(
        DBInstanceIdentifier="app-db", DBInstanceClass="db.t3.micro", Engine="mysql",
        MasterUsername="admin", MasterUserPassword="password123", AllocatedStorage=20,
        DBSubnetGroupName="db-subnets", VpcSecurityGroupIds=[sg_db], AvailabilityZone=AZ_A,
    )["DBInstance"]

    fn = lam.create_function(
        FunctionName="worker", Runtime="python3.12", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _zip()}, VpcConfig={"SubnetIds": [priv_a, priv_c], "SecurityGroupIds": [sg_lambda]},
    )

    return {
        "vpc": vpc, "pub_a": pub_a, "pub_c": pub_c, "priv_a": priv_a, "priv_c": priv_c,
        "igw": igw, "nat": nat, "sg_alb": sg_alb, "sg_web": sg_web, "sg_db": sg_db, "sg_lambda": sg_lambda,
        "web": web, "alb": alb["LoadBalancerArn"], "tg": tg, "db": db["DBInstanceArn"],
        "fn": fn["FunctionArn"], "role": role_arn,
    }
