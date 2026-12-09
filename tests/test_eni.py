"""実際の AWS が返す ENI の属性パターンで所有者判定を確認する。"""

import pytest

from aws_mermaid.eni import classify_eni


def eni(description="", itype="interface", requester="", instance=None):
    data = {"NetworkInterfaceId": "eni-0001", "Description": description, "InterfaceType": itype,
            "RequesterId": requester}
    if instance:
        data["Attachment"] = {"InstanceId": instance}
    return data


@pytest.mark.parametrize("data,kind,ref", [
    (eni("Primary network interface", instance="i-0abc"), "ec2", "i-0abc"),
    (eni("Interface for NAT Gateway nat-0a1b2c3d4e5f60718", "nat_gateway"), "nat", "nat-0a1b2c3d4e5f60718"),
    (eni("VPC Endpoint Interface vpce-0123456789abcdef0", "vpc_endpoint"), "vpce", "vpce-0123456789abcdef0"),
    (eni("AWS Lambda VPC ENI-worker-8a7b6c5d-1234-4abc-9def-0123456789ab", "lambda"), "lambda", "worker"),
    (eni("AWS Lambda VPC ENI-my-func", "lambda"), "lambda", "my-func"),
    (eni("EFS mount target for fs-0123abcd (fsmt-0456ef)", "efs"), "efs", "fs-0123abcd"),
    (eni("ELB app/web-alb/50dc6c495c0c9188", requester="amazon-elb"), "lb", "web-alb"),
    (eni("ELB net/api-nlb/73e2d6bc24d8a067", "network_load_balancer", "amazon-elb"), "lb", "api-nlb"),
    (eni("ELB legacy-clb", requester="amazon-elb"), "clb", "legacy-clb"),
    (eni("RDSNetworkInterface", requester="amazon-rds"), "rds", ""),
    (eni("ElastiCache redis-0001-001", requester="amazon-elasticache"), "elasticache", "redis-0001-001"),
    (eni("Network Interface for Transit Gateway Attachment tgw-attach-0abc123", "transit_gateway"),
     "tgw_attach", "tgw-attach-0abc123"),
    (eni("arn:aws:ecs:ap-northeast-1:123456789012:attachment/1234"), "ecs", "eni-0001"),
    (eni("Amazon EKS prod-cluster"), "eks", "prod-cluster"),
    (eni("something custom"), "eni", "eni-0001"),
])
def test_classify(data, kind, ref):
    owner = classify_eni(data)
    assert (owner.kind, owner.ref) == (kind, ref)


def test_alb_label_by_type():
    assert classify_eni(eni("ELB net/x/abc")).label == "NLB"
    assert classify_eni(eni("ELB gwy/x/abc")).label == "GWLB"
