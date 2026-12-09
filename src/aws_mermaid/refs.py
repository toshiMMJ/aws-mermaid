"""コマンドラインで渡されたリソース ID / ARN / 名前を解析する。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

# 解析結果の種類
KINDS = (
    "instance", "vpc", "subnet", "sg", "volume", "eni", "nat", "igw",
    "lb", "clb", "tg", "rds", "rds_cluster", "lambda", "asg",
)

# --type で受け付ける別名
TYPE_ALIASES = {
    "ec2": "instance", "instance": "instance",
    "vpc": "vpc", "subnet": "subnet",
    "sg": "sg", "security-group": "sg",
    "ebs": "volume", "volume": "volume",
    "eni": "eni", "nat": "nat", "igw": "igw",
    "alb": "lb", "nlb": "lb", "elb": "lb", "lb": "lb",
    "clb": "clb",
    "tg": "tg", "target-group": "tg",
    "rds": "rds", "db": "rds",
    "aurora": "rds_cluster", "rds-cluster": "rds_cluster",
    "lambda": "lambda", "function": "lambda",
    "asg": "asg", "autoscaling": "asg",
}

_PREFIXES = (
    ("i-", "instance"), ("vpc-", "vpc"), ("subnet-", "subnet"), ("sg-", "sg"),
    ("vol-", "volume"), ("eni-", "eni"), ("nat-", "nat"), ("igw-", "igw"),
)

# RDS の DbiResourceId (例: db-ABCDEFGHIJKLMNOPQRSTUVWXYZ)
_DBI_RESOURCE_ID = re.compile(r"^db-[A-Z0-9]{20,}$")

_EC2_ARN_TYPES = {
    "instance": "instance", "vpc": "vpc", "subnet": "subnet",
    "security-group": "sg", "volume": "volume", "network-interface": "eni",
    "natgateway": "nat", "internet-gateway": "igw",
}


class RefError(ValueError):
    pass


@dataclass(frozen=True)
class Ref:
    kind: str
    value: str                    # ID・名前・ARN (各 kind のリゾルバが解釈する)
    region: Optional[str] = None  # ARN から読み取れた場合のみ


def parse_ref(text: str, type_hint: Optional[str] = None) -> Ref:
    """優先順: 個別の種別指定 (rds:my-db) > ARN > type_hint (--type) > ID のプレフィックス。"""
    text = text.strip()
    if not text:
        raise RefError("空のリソース ID です")

    if text.startswith("arn:"):
        return _parse_arn(text)

    prefix, sep, rest = text.partition(":")
    if sep and prefix.lower() in TYPE_ALIASES:
        if not rest:
            raise RefError(f"'{text}' の名前が空です")
        return Ref(TYPE_ALIASES[prefix.lower()], rest)

    if type_hint:
        kind = TYPE_ALIASES.get(type_hint.lower())
        if kind is None:
            raise RefError(f"未対応の --type です: {type_hint}")
        return Ref(kind, text)

    for prefix, kind in _PREFIXES:
        if text.startswith(prefix):
            return Ref(kind, text)
    if _DBI_RESOURCE_ID.match(text):
        return Ref("rds", text)

    raise RefError(
        f"'{text}' の種類を判別できません。ARN を渡すか、rds:{text} のように種別を付けるか、"
        "--type (例: --type rds) を指定してください"
    )


def _parse_arn(arn: str) -> Ref:
    parts = arn.split(":", 5)
    if len(parts) < 6:
        raise RefError(f"ARN の形式が不正です: {arn}")
    _, _partition, service, region, _account, resource = parts
    region = region or None

    if service == "ec2":
        rtype, _, rid = resource.partition("/")
        kind = _EC2_ARN_TYPES.get(rtype)
        if kind and rid:
            return Ref(kind, rid, region)
    elif service == "elasticloadbalancing":
        if resource.startswith("loadbalancer/app/") or resource.startswith("loadbalancer/net/") \
                or resource.startswith("loadbalancer/gwy/"):
            return Ref("lb", arn, region)
        if resource.startswith("loadbalancer/"):
            return Ref("clb", resource.split("/", 1)[1], region)
        if resource.startswith("targetgroup/"):
            return Ref("tg", arn, region)
    elif service == "rds":
        rtype, _, name = resource.partition(":")
        if rtype == "db" and name:
            return Ref("rds", name, region)
        if rtype == "cluster" and name:
            return Ref("rds_cluster", name, region)
    elif service == "lambda":
        if resource.startswith("function:"):
            return Ref("lambda", arn, region)
    elif service == "autoscaling":
        marker = "autoScalingGroupName/"
        if marker in resource:
            return Ref("asg", resource.split(marker, 1)[1], region)

    raise RefError(f"未対応の ARN です: {arn}")
