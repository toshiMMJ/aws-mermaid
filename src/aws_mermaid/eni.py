"""ENI (ネットワークインターフェース) の属性から、それを所有するリソースを推定する。

VPC 内のリソースは必ず ENI を持つため、「このセキュリティグループ / サブネットを
使っているのは誰か」を ENI から網羅的に引ける。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict

_ELBV2 = re.compile(r"^ELB (app|net|gwy)/([^/]+)/[0-9a-f]+$")
_CLB = re.compile(r"^ELB (\S+)$")
_NAT = re.compile(r"\b(nat-[0-9a-f]+)\b")
_VPCE = re.compile(r"\b(vpce-[0-9a-f]+)\b")
_EFS = re.compile(r"\b(fs-[0-9a-f]+)\b")
_CACHE = re.compile(r"^ElastiCache (\S+)$")
_LAMBDA = re.compile(
    r"^AWS Lambda VPC ENI-(.+?)(?:-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?$"
)
_TGW_ATTACH = re.compile(r"\b(tgw-attach-[0-9a-f]+)\b")
_EKS = re.compile(r"^Amazon EKS (\S+)$")


@dataclass(frozen=True)
class EniOwner:
    kind: str   # ec2 | lb | clb | rds | lambda | nat | vpce | efs | elasticache | ecs | eks | tgw_attach | eni
    ref: str    # 所有リソースを特定する手がかり (ID や名前)
    label: str  # 人が読める説明


def classify_eni(eni: Dict[str, Any]) -> EniOwner:
    desc = (eni.get("Description") or "").strip()
    itype = eni.get("InterfaceType") or "interface"
    requester = eni.get("RequesterId") or ""
    attachment = eni.get("Attachment") or {}
    eni_id = eni.get("NetworkInterfaceId", "")

    if attachment.get("InstanceId"):
        return EniOwner("ec2", attachment["InstanceId"], "EC2 instance")

    if itype == "nat_gateway" or desc.startswith("Interface for NAT Gateway"):
        m = _NAT.search(desc)
        return EniOwner("nat", m.group(1) if m else eni_id, "NAT Gateway")

    if itype in ("vpc_endpoint", "gateway_load_balancer_endpoint") or desc.startswith("VPC Endpoint"):
        m = _VPCE.search(desc)
        return EniOwner("vpce", m.group(1) if m else eni_id, "VPC Endpoint")

    if itype == "lambda" or desc.startswith("AWS Lambda VPC ENI"):
        m = _LAMBDA.match(desc)
        return EniOwner("lambda", m.group(1) if m else "", "Lambda")

    if itype == "efs" or desc.startswith("EFS mount target"):
        m = _EFS.search(desc)
        return EniOwner("efs", m.group(1) if m else eni_id, "EFS mount target")

    m = _ELBV2.match(desc)
    if m:
        lb_type = {"app": "ALB", "net": "NLB", "gwy": "GWLB"}[m.group(1)]
        return EniOwner("lb", m.group(2), lb_type)
    m = _CLB.match(desc)
    if m and (requester == "amazon-elb" or desc.startswith("ELB ")):
        return EniOwner("clb", m.group(1), "CLB")

    if requester == "amazon-rds" or desc == "RDSNetworkInterface":
        return EniOwner("rds", "", "RDS")

    m = _CACHE.match(desc)
    if m:
        return EniOwner("elasticache", m.group(1), "ElastiCache")

    if itype == "transit_gateway":
        m = _TGW_ATTACH.search(desc)
        return EniOwner("tgw_attach", m.group(1) if m else eni_id, "Transit Gateway attachment")

    if desc.startswith("arn:aws:ecs:") or "ecs" in requester.lower():
        return EniOwner("ecs", eni_id, "ECS task")

    m = _EKS.match(desc)
    if m:
        return EniOwner("eks", m.group(1), "EKS")

    return EniOwner("eni", eni_id, desc or itype)
