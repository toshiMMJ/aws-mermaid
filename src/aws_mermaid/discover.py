"""起点リソースから関連リソースを辿ってグラフを組み立てる。

探索の考え方:
- 起点 (深さ 0) から「関連リソース」を 1 ホップずつ辿る。--depth N のとき、
  深さ N 未満のノードだけを展開する (既定 1 = 起点だけを展開)。
- 関連リソースとは: アタッチ (EBS, IAM ロール)、管理元 (ASG)、
  ロードバランサー経由の転送元 / 転送先、セキュリティグループで通信が許可された相手。
- VPC / サブネット / ルートテーブルの経路先 (IGW, NAT など) は「配置の文脈」として
  常に追加するが、起点でない限り展開しない。
- 最後に、図に載った全サブネットの経路と、全ノード間のセキュリティグループの許可を辺にする。
"""

from __future__ import annotations

import logging
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from functools import partial
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple

from .api import AwsApi, ResourceNotFound
from .eni import EniOwner, classify_eni
from .model import (
    EDGE_ATTACH, EDGE_FLOW, EDGE_LB, EDGE_ROUTE, SCOPE_EXTERNAL, SCOPE_GLOBAL, Graph, Node,
)
from .refs import Ref

log = logging.getLogger(__name__)

Adder = Callable[[], str]

# セキュリティグループのメンバー検索で、ENI ではなく各サービスの API から直接引く種類
_DIRECT_KINDS = frozenset({"lb", "clb", "rds", "lambda"})

_PROTOCOLS = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}


@dataclass
class Options:
    depth: int = 1             # 関連リソースを辿るホップ数
    volumes: bool = True       # EC2 の EBS ボリュームを載せる
    iam: bool = True           # IAM ロールを載せる
    routes: bool = True        # ルートテーブルの経路を辺にする
    sg_flows: bool = True      # セキュリティグループの許可を辺にする
    cidr_sources: bool = True  # CIDR / プレフィックスリストを通信元として載せる
    target_scan: bool = True   # ターゲットグループを走査して LB を探す
    max_peers: int = 15        # 1 つの SG から辿る相手の上限 (超えたら 1 ノードにまとめる)


# ---------------------------------------------------------------------- helpers
def tag_name(tags: Optional[Iterable[Dict[str, str]]]) -> Optional[str]:
    for tag in tags or []:
        if tag.get("Key") == "Name" and tag.get("Value"):
            return tag["Value"]
    return None


def format_port(perm: Dict[str, Any]) -> str:
    proto = str(perm.get("IpProtocol", "-1"))
    proto = _PROTOCOLS.get(proto, proto)
    if proto == "-1":
        return "all"
    lo, hi = perm.get("FromPort"), perm.get("ToPort")
    if proto in ("icmp", "icmpv6") or lo is None or lo == -1:
        return proto
    if lo == hi:
        return f"{proto}/{lo}"
    if lo == 0 and hi == 65535:
        return f"{proto}/all"
    return f"{proto}/{lo}-{hi}"


def _port_sort_key(label: str) -> Tuple[str, int, str]:
    m = re.match(r"^([a-z0-9-]+)/(\d+)", label)
    return (m.group(1), int(m.group(2)), label) if m else (label, -1, label)


def join_limited(items: Iterable[str], limit: int = 3) -> str:
    seen: List[str] = []
    for item in items:
        if item and item not in seen:
            seen.append(item)
    if len(seen) <= limit:
        return ", ".join(seen)
    return ", ".join(seen[:limit]) + f" +{len(seen) - limit}"


def _forward_targets(actions: Iterable[Dict[str, Any]]) -> List[str]:
    out: List[str] = []
    for action in actions or []:
        if action.get("Type") != "forward":
            continue
        if action.get("TargetGroupArn"):
            out.append(action["TargetGroupArn"])
        for tg in (action.get("ForwardConfig") or {}).get("TargetGroups", []):
            if tg.get("TargetGroupArn") and tg["TargetGroupArn"] not in out:
                out.append(tg["TargetGroupArn"])
    return out


def _rule_condition(rule: Dict[str, Any]) -> str:
    for cond in rule.get("Conditions", []):
        values = (cond.get("Values")
                  or (cond.get("PathPatternConfig") or {}).get("Values")
                  or (cond.get("HostHeaderConfig") or {}).get("Values")
                  or [])
        if values:
            return values[0] + (" …" if len(values) > 1 else "")
    return "(rule)"


def _db_subnet(db: Dict[str, Any]) -> Optional[str]:
    """DB サブネットグループのうち、DB の AZ にあるサブネットを返す。"""
    az = db.get("AvailabilityZone")
    for sub in (db.get("DBSubnetGroup") or {}).get("Subnets", []):
        if (sub.get("SubnetAvailabilityZone") or {}).get("Name") == az:
            return sub.get("SubnetIdentifier")
    return None


def _db_sgs(db: Dict[str, Any]) -> List[str]:
    return [g["VpcSecurityGroupId"] for g in db.get("VpcSecurityGroups", []) if g.get("VpcSecurityGroupId")]


def _unique(items: Iterable[str]) -> List[str]:
    out: List[str] = []
    for item in items:
        if item and item not in out:
            out.append(item)
    return out


# ---------------------------------------------------------------------- discoverer
class Discoverer:
    def __init__(self, api: AwsApi, options: Optional[Options] = None) -> None:
        self.api = api
        self.opts = options or Options()
        self.g = Graph(api.region)
        self._queue: Deque[Tuple[str, int]] = deque()
        self._depth: Dict[str, int] = {}
        self._expanded: Set[str] = set()

    # ------------------------------------------------------------------ main loop
    def discover(self, refs: Iterable[Ref]) -> Graph:
        for ref in refs:
            for key in self._resolve_root(ref):
                self.g.add_root(key)
                self._visit(key, 0)

        while self._queue:
            key, depth = self._queue.popleft()
            if key in self._expanded:
                continue
            self._expanded.add(key)
            node = self.g.nodes[key]
            log.debug("expand %s (depth %d)", key, depth)
            expander = getattr(self, f"_expand_{node.kind}", None)
            if expander is not None:
                expander(node, depth + 1)
            elif node.security_groups:
                self._sg_peers(node.key, node.security_groups, depth + 1)

        self._link_existing_lbs()
        if self.opts.routes:
            self._add_routes()
        if self.opts.sg_flows:
            self._add_sg_flows()
        return self.g

    def _visit(self, key: str, depth: int) -> None:
        prev = self._depth.get(key)
        if prev is not None and prev <= depth:
            return
        self._depth[key] = depth
        if depth < self.opts.depth and key not in self._expanded:
            self._queue.append((key, depth))

    def _add_peer(self, adder: Adder, depth: int) -> str:
        key = adder()
        self._visit(key, depth)
        return key

    # ------------------------------------------------------------------ roots
    def _resolve_root(self, ref: Ref) -> List[str]:
        api, kind, value = self.api, ref.kind, ref.value
        if kind == "instance":
            return [self.add_instance(api.ec2_get("instance", value, required=True))]
        if kind == "vpc":
            api.ec2_get("vpc", value, required=True)
            return [self.add_vpc(value)]
        if kind == "subnet":
            api.ec2_get("subnet", value, required=True)
            return [self.add_subnet(value) or value]
        if kind == "sg":
            return [self.add_sg(api.ec2_get("sg", value, required=True))]
        if kind == "volume":
            return [self.add_volume(api.ec2_get("volume", value, required=True))]
        if kind == "nat":
            return [self.add_nat(api.ec2_get("nat", value, required=True))]
        if kind == "igw":
            return [self.add_igw(api.ec2_get("igw", value, required=True))]
        if kind == "eni":
            eni = api.ec2_get("eni", value, required=True)
            return [adder() for adder in self._eni_owner_cands(eni).values()]
        if kind == "lb":
            lb = (api.load_balancer(value, required=True) if value.startswith("arn:")
                  else api.load_balancer_by_name(value))
            if lb is None:
                raise ResourceNotFound(value)
            return [self.add_lb(lb)]
        if kind == "clb":
            clb = self._classic_by_name(value)
            if clb is None:
                raise ResourceNotFound(value)
            return [self.add_clb(clb)]
        if kind == "tg":
            tg = (api.target_group(value, required=True) if value.startswith("arn:")
                  else next((t for t in api.target_groups() if t["TargetGroupName"] == value), None))
            if tg is None:
                raise ResourceNotFound(value)
            return [self.add_tg(tg)]
        if kind == "rds":
            dbs = [db for db in api.db_instances()
                   if value in (db["DBInstanceIdentifier"], db.get("DBInstanceArn"), db.get("DbiResourceId"))]
            if not dbs:
                raise ResourceNotFound(value)
            return [self.add_db(db) for db in dbs]
        if kind == "rds_cluster":
            cluster = next((c for c in api.db_clusters()
                            if value in (c["DBClusterIdentifier"], c.get("DBClusterArn"))), None)
            if cluster is None:
                raise ResourceNotFound(value)
            members = {m["DBInstanceIdentifier"] for m in cluster.get("DBClusterMembers", [])}
            return [self.add_db(db) for db in api.db_instances() if db["DBInstanceIdentifier"] in members]
        if kind == "lambda":
            return [self.add_function(api.function(value))]
        if kind == "asg":
            return [self.add_asg(api.asg(value, required=True))]
        raise ValueError(f"unsupported kind: {kind}")

    # ------------------------------------------------------------------ placement
    def _node(self, node: Node) -> str:
        return self.g.add_node(node).key

    def _place(self, node: Node, subnet_id: Optional[str] = None, vpc_id: Optional[str] = None) -> None:
        if subnet_id:
            sk = self.add_subnet(subnet_id)
            if sk:
                sn = self.g.nodes[sk]
                node.subnet, node.vpc, node.az = sk, sn.vpc, sn.az
                return
        if vpc_id:
            node.vpc = self.add_vpc(vpc_id)

    def add_vpc(self, vpc_id: str) -> str:
        if vpc_id in self.g.nodes:
            return vpc_id
        vpc = self.api.ec2_get("vpc", vpc_id) or {}
        return self._node(Node(
            vpc_id, "vpc", "VPC", tag_name(vpc.get("Tags")) or vpc_id, ident=vpc_id,
            lines=[vpc["CidrBlock"]] if vpc.get("CidrBlock") else [], raw=vpc or None,
        ))

    def add_subnet(self, subnet_id: str) -> Optional[str]:
        if subnet_id in self.g.nodes:
            return subnet_id
        sn = self.api.ec2_get("subnet", subnet_id)
        if not sn:
            return None
        node = Node(
            subnet_id, "subnet", "Subnet", tag_name(sn.get("Tags")) or subnet_id, ident=subnet_id,
            lines=[sn.get("CidrBlock", "")], az=sn.get("AvailabilityZone"), raw=sn,
        )
        node.vpc = self.add_vpc(sn["VpcId"])
        return self._node(node)

    # ------------------------------------------------------------------ node builders
    def add_instance(self, inst: Dict[str, Any]) -> str:
        key = inst["InstanceId"]
        if key in self.g.nodes:
            return key
        lines = [f"{inst.get('InstanceType', '?')} · {inst.get('PrivateIpAddress', '-')}"]
        public_ip = inst.get("PublicIpAddress")
        if public_ip:
            is_eip = any((ni.get("Association") or {}).get("IpOwnerId") not in (None, "amazon")
                         for ni in inst.get("NetworkInterfaces", []))
            lines.append(f"{'EIP' if is_eip else 'Public IP'} {public_ip}")
        state = (inst.get("State") or {}).get("Name")
        if state and state != "running":
            lines.append(f"state: {state}")
        sgs = _unique([g["GroupId"] for g in inst.get("SecurityGroups", [])]
                      + [g["GroupId"] for ni in inst.get("NetworkInterfaces", []) for g in ni.get("Groups", [])])
        node = Node(key, "ec2", "EC2", tag_name(inst.get("Tags")) or key, ident=key,
                    lines=lines, security_groups=sgs, raw=inst)
        self._place(node, subnet_id=inst.get("SubnetId"), vpc_id=inst.get("VpcId"))
        return self._node(node)

    def add_volume(self, vol: Dict[str, Any], place_like: Optional[Node] = None) -> str:
        key = vol["VolumeId"]
        if key in self.g.nodes:
            return key
        lines = [f"{vol.get('VolumeType', '?')} · {vol.get('Size', '?')} GiB"]
        if vol.get("Encrypted"):
            lines.append("encrypted")
        node = Node(key, "ebs", "EBS", tag_name(vol.get("Tags")) or key, ident=key, lines=lines,
                    az=vol.get("AvailabilityZone"), raw=vol)
        if place_like is not None:
            node.subnet, node.vpc, node.az = place_like.subnet, place_like.vpc, place_like.az
        else:
            for att in vol.get("Attachments", []):
                inst = self.api.ec2_get("instance", att.get("InstanceId", ""))
                if inst:
                    self._place(node, subnet_id=inst.get("SubnetId"), vpc_id=inst.get("VpcId"))
                    break
        return self._node(node)

    def add_role(self, role: Dict[str, Any]) -> str:
        arn = role["Arn"]
        return self._node(Node(arn, "iam_role", "IAM Role",
                               role.get("RoleName") or arn.rsplit("/", 1)[-1], scope=SCOPE_GLOBAL))

    def add_sg(self, sg: Dict[str, Any]) -> str:
        key = sg["GroupId"]
        if key in self.g.nodes:
            return key
        node = Node(key, "sg", "Security Group", sg.get("GroupName") or key, ident=key,
                    lines=[sg["Description"]] if sg.get("Description") else [], raw=sg)
        self._place(node, vpc_id=sg.get("VpcId"))
        return self._node(node)

    def add_asg(self, asg: Dict[str, Any]) -> str:
        key = asg["AutoScalingGroupARN"]
        if key in self.g.nodes:
            return key
        lines = [f"desired {asg.get('DesiredCapacity')} (min {asg.get('MinSize')} / max {asg.get('MaxSize')})"]
        node = Node(key, "asg", "Auto Scaling", asg["AutoScalingGroupName"], lines=lines, raw=asg)
        subnets = [s.strip() for s in (asg.get("VPCZoneIdentifier") or "").split(",") if s.strip()]
        sn = self.api.ec2_get("subnet", subnets[0]) if subnets else None
        self._place(node, vpc_id=sn.get("VpcId") if sn else None)
        return self._node(node)

    def add_lb(self, lb: Dict[str, Any]) -> str:
        key = lb["LoadBalancerArn"]
        if key in self.g.nodes:
            return key
        type_label = {"application": "ALB", "network": "NLB", "gateway": "GWLB"}.get(lb.get("Type", ""), "ELB")
        node = Node(key, "lb", type_label, lb["LoadBalancerName"],
                    lines=[lb["Scheme"]] if lb.get("Scheme") else [],
                    security_groups=list(lb.get("SecurityGroups", [])), raw=lb)
        self._place(node, vpc_id=lb.get("VpcId"))
        return self._node(node)

    def add_clb(self, clb: Dict[str, Any]) -> str:
        key = f"clb:{clb['LoadBalancerName']}"
        if key in self.g.nodes:
            return key
        node = Node(key, "clb", "CLB", clb["LoadBalancerName"],
                    lines=[clb["Scheme"]] if clb.get("Scheme") else [],
                    security_groups=list(clb.get("SecurityGroups", [])), raw=clb)
        self._place(node, vpc_id=clb.get("VPCId"))
        return self._node(node)

    def add_tg(self, tg: Dict[str, Any]) -> str:
        key = tg["TargetGroupArn"]
        if key in self.g.nodes:
            return key
        if tg.get("Protocol") and tg.get("Port"):
            line = f"{tg['Protocol']}:{tg['Port']} ({tg.get('TargetType', '?')})"
        else:
            line = tg.get("TargetType", "")
        node = Node(key, "tg", "Target Group", tg["TargetGroupName"], lines=[line], raw=tg)
        self._place(node, vpc_id=tg.get("VpcId"))
        return self._node(node)

    def add_db(self, db: Dict[str, Any]) -> str:
        key = db.get("DBInstanceArn") or db["DBInstanceIdentifier"]
        if key in self.g.nodes:
            return key
        engine = db.get("Engine", "")
        lines = [f"{engine} {db.get('EngineVersion', '')}".strip(), db.get("DBInstanceClass", "")]
        if db.get("MultiAZ"):
            lines.append("Multi-AZ")
        if db.get("DBClusterIdentifier"):
            lines.append(f"cluster: {db['DBClusterIdentifier']}")
        node = Node(key, "rds", "Aurora" if engine.startswith("aurora") else "RDS",
                    db["DBInstanceIdentifier"], lines=lines, security_groups=_db_sgs(db), raw=db)
        self._place(node, subnet_id=_db_subnet(db), vpc_id=(db.get("DBSubnetGroup") or {}).get("VpcId"))
        return self._node(node)

    def add_function(self, fn: Dict[str, Any]) -> str:
        key = fn["FunctionArn"]
        if key in self.g.nodes:
            return key
        vpc_cfg = fn.get("VpcConfig") or {}
        node = Node(key, "lambda", "Lambda", fn["FunctionName"],
                    lines=[fn.get("Runtime") or fn.get("PackageType") or ""],
                    security_groups=list(vpc_cfg.get("SecurityGroupIds") or []), raw=fn)
        self._place(node, vpc_id=self._function_vpc(fn))
        return self._node(node)

    def _function_vpc(self, fn: Dict[str, Any]) -> Optional[str]:
        """Lambda の VPC。VpcConfig.VpcId よりサブネットの所属を優先する。"""
        cfg = fn.get("VpcConfig") or {}
        for subnet_id in cfg.get("SubnetIds") or []:
            sn = self.api.ec2_get("subnet", subnet_id)
            if sn:
                return sn["VpcId"]
        return cfg.get("VpcId") or None

    def add_nat(self, nat: Dict[str, Any]) -> str:
        key = nat["NatGatewayId"]
        if key in self.g.nodes:
            return key
        lines = [f"EIP {a['PublicIp']}" for a in nat.get("NatGatewayAddresses", []) if a.get("PublicIp")]
        if nat.get("ConnectivityType") == "private":
            lines.append("private")
        node = Node(key, "nat", "NAT Gateway", tag_name(nat.get("Tags")) or key, ident=key, lines=lines, raw=nat)
        self._place(node, subnet_id=nat.get("SubnetId"), vpc_id=nat.get("VpcId"))
        return self._node(node)

    def add_igw(self, igw: Dict[str, Any]) -> str:
        key = igw["InternetGatewayId"]
        if key in self.g.nodes:
            return key
        node = Node(key, "igw", "Internet Gateway", tag_name(igw.get("Tags")) or key, ident=key, raw=igw)
        vpc_id = next((a["VpcId"] for a in igw.get("Attachments", []) if a.get("VpcId")), None)
        self._place(node, vpc_id=vpc_id)
        return self._node(node)

    def add_vpce(self, vpce_id: str) -> str:
        if vpce_id in self.g.nodes:
            return vpce_id
        ep = self.api.ec2_get("vpce", vpce_id) or {}
        service = (ep.get("ServiceName") or "").rsplit(".", 1)[-1]
        node = Node(vpce_id, "vpce", "VPC Endpoint", tag_name(ep.get("Tags")) or service or vpce_id,
                    ident=vpce_id, lines=[ep["VpcEndpointType"]] if ep.get("VpcEndpointType") else [],
                    security_groups=[g["GroupId"] for g in ep.get("Groups", []) if g.get("GroupId")],
                    raw=ep or None)
        self._place(node, vpc_id=ep.get("VpcId"))
        return self._node(node)

    def add_cache(self, cluster_id: str, cluster: Optional[Dict[str, Any]], eni: Dict[str, Any]) -> str:
        key = f"elasticache:{cluster_id}"
        if key in self.g.nodes:
            return key
        cluster = cluster or {}
        sgs = [g["SecurityGroupId"] for g in cluster.get("SecurityGroups", []) if g.get("SecurityGroupId")]
        lines = [f"{cluster.get('Engine', '')} {cluster.get('EngineVersion', '')}".strip(),
                 cluster.get("CacheNodeType", "")]
        node = Node(key, "elasticache", "ElastiCache", cluster_id, lines=[l for l in lines if l],
                    security_groups=sgs or [g["GroupId"] for g in eni.get("Groups", [])], raw=cluster or None)
        self._place(node, subnet_id=eni.get("SubnetId"), vpc_id=eni.get("VpcId"))
        return self._node(node)

    def add_generic(self, owner: EniOwner, eni: Dict[str, Any]) -> str:
        key = self._generic_key(owner, eni)
        groups = [g["GroupId"] for g in eni.get("Groups", []) if g.get("GroupId")]
        existing = self.g.nodes.get(key)
        if existing is not None:
            existing.security_groups = _unique(existing.security_groups + groups)
            return key
        eni_id = eni.get("NetworkInterfaceId", "")
        kind = owner.kind if owner.kind in ("efs", "ecs", "eks") else "eni"
        type_label = {
            "efs": "EFS", "eks": "EKS", "ecs": "ECS task", "tgw_attach": "TGW Attachment",
            "lambda": "Lambda", "rds": "RDS", "nat": "NAT Gateway", "vpce": "VPC Endpoint",
            "lb": owner.label, "clb": "CLB", "elasticache": "ElastiCache",
        }.get(owner.kind, "ENI")
        if owner.kind in ("efs", "eks", "tgw_attach"):
            name = owner.ref
        else:
            name = (eni.get("Description") or eni_id)[:48]
        lines = [eni["PrivateIpAddress"]] if eni.get("PrivateIpAddress") and kind != "efs" else []
        node = Node(key, kind, type_label, name, ident=eni_id if key == eni_id else "",
                    lines=lines, security_groups=groups, raw=eni)
        multi_subnet = owner.kind in ("efs", "eks", "tgw_attach")
        self._place(node, subnet_id=None if multi_subnet else eni.get("SubnetId"), vpc_id=eni.get("VpcId"))
        return self._node(node)

    def _generic_key(self, owner: EniOwner, eni: Dict[str, Any]) -> str:
        if owner.kind in ("efs", "tgw_attach") and owner.ref:
            return owner.ref
        if owner.kind == "eks" and owner.ref:
            return f"eks:{owner.ref}"
        return eni.get("NetworkInterfaceId", "")

    def _add_simple(self, key: str, kind: str, type_label: str, vpc_id: Optional[str] = None) -> str:
        if key in self.g.nodes:
            return key
        node = Node(key, kind, type_label, key, ident=key)
        self._place(node, vpc_id=vpc_id)
        return self._node(node)

    def _add_cidr(self, cidr: str, description: Optional[str]) -> str:
        if cidr in ("0.0.0.0/0", "::/0"):
            return self._node(Node("internet", "internet", "Internet", "Internet", scope=SCOPE_EXTERNAL))
        key = f"cidr:{cidr}"
        existing = self.g.nodes.get(key)
        if existing is not None:
            if description and description not in existing.lines:
                existing.lines.append(description)
            return key
        return self._node(Node(key, "cidr", "CIDR", cidr, lines=[description] if description else [],
                               scope=SCOPE_EXTERNAL))

    def _add_prefix_list(self, pl_id: str) -> str:
        key = f"pl:{pl_id}"
        if key in self.g.nodes:
            return key
        name = self.api.prefix_list_name(pl_id) or pl_id
        return self._node(Node(key, "pl", "Prefix List", name, ident=pl_id, scope=SCOPE_EXTERNAL))

    def _add_sg_summary(self, sg_id: str, count: int) -> str:
        key = f"sggroup:{sg_id}"
        if key in self.g.nodes:
            return key
        sg = self.api.ec2_get("sg", sg_id) or {}
        node = Node(key, "sggroup", "SG members", sg.get("GroupName") or sg_id, ident=sg_id,
                    lines=[f"{count} resources (省略)"], security_groups=[sg_id])
        self._place(node, vpc_id=sg.get("VpcId"))
        return self._node(node)

    def _add_external_sg(self, sg_id: str) -> str:
        key = f"sgext:{sg_id}"
        return self._node(Node(key, "sgext", "SG (参照不可)", sg_id, scope=SCOPE_EXTERNAL,
                               security_groups=[sg_id]))

    # ------------------------------------------------------------------ lookups
    def _classic_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        return next((c for c in self.api.classic_lbs() if c["LoadBalancerName"] == name), None)

    def _eni_by_ip(self, ip: str, vpc_id: Optional[str]) -> Optional[Dict[str, Any]]:
        filters: Dict[str, List[str]] = {"addresses.private-ip-address": [ip]}
        if vpc_id:
            filters["vpc-id"] = [vpc_id]
        found = self.api.ec2_find("eni", filters)
        return found[0] if found else None

    def _eni_owner_cands(self, eni: Dict[str, Any], owner: Optional[EniOwner] = None) -> Dict[str, Adder]:
        """ENI の所有リソースを特定し、{ノードキー: 追加関数} を返す。特定できなければ ENI 自体。"""
        owner = owner or classify_eni(eni)
        api = self.api
        groups = {g["GroupId"] for g in eni.get("Groups", []) if g.get("GroupId")}
        subnet_id = eni.get("SubnetId")

        if owner.kind == "eni" and eni.get("VpcId"):
            # 説明文で判別できなくても、NAT Gateway は自分の ENI ID を持っている
            for nat in api.ec2_find("nat", {"vpc-id": [eni["VpcId"]]}):
                if any(a.get("NetworkInterfaceId") == eni.get("NetworkInterfaceId")
                       for a in nat.get("NatGatewayAddresses", [])):
                    return {nat["NatGatewayId"]: partial(self.add_nat, nat)}

        if owner.kind == "ec2":
            inst = api.ec2_get("instance", owner.ref)
            if inst:
                return {inst["InstanceId"]: partial(self.add_instance, inst)}
        elif owner.kind == "nat":
            nat = api.ec2_get("nat", owner.ref)
            if nat:
                return {nat["NatGatewayId"]: partial(self.add_nat, nat)}
        elif owner.kind == "vpce" and owner.ref.startswith("vpce-"):
            return {owner.ref: partial(self.add_vpce, owner.ref)}
        elif owner.kind == "lb":
            lb = api.load_balancer_by_name(owner.ref)
            if lb:
                return {lb["LoadBalancerArn"]: partial(self.add_lb, lb)}
        elif owner.kind == "clb":
            clb = self._classic_by_name(owner.ref)
            if clb:
                return {f"clb:{clb['LoadBalancerName']}": partial(self.add_clb, clb)}
        elif owner.kind == "rds":
            found = {}
            for db in api.db_instances():
                subnets = {s.get("SubnetIdentifier") for s in (db.get("DBSubnetGroup") or {}).get("Subnets", [])}
                if groups & set(_db_sgs(db)) and subnet_id in subnets:
                    found[db.get("DBInstanceArn") or db["DBInstanceIdentifier"]] = partial(self.add_db, db)
            if found:
                return found
        elif owner.kind == "lambda":
            found = {}
            for fn in api.functions():
                cfg = fn.get("VpcConfig") or {}
                if set(cfg.get("SecurityGroupIds") or []) == groups and subnet_id in (cfg.get("SubnetIds") or []):
                    found[fn["FunctionArn"]] = partial(self.add_function, fn)
            if found:
                return found
        elif owner.kind == "elasticache":
            cluster = api.cache_cluster(owner.ref)
            return {f"elasticache:{owner.ref}": partial(self.add_cache, owner.ref, cluster, eni)}

        return {self._generic_key(owner, eni): partial(self.add_generic, owner, eni)}

    def _members(self, scope: str, value: str) -> Dict[str, Adder]:
        """セキュリティグループ / サブネット / VPC に属するリソースを {キー: 追加関数} で返す。"""
        api = self.api
        cands: Dict[str, Adder] = {}

        inst_filter = {"sg": "instance.group-id", "subnet": "subnet-id", "vpc": "vpc-id"}[scope]
        for inst in api.ec2_find("instance", {inst_filter: [value]}):
            cands[inst["InstanceId"]] = partial(self.add_instance, inst)

        eni_filter = {"sg": "group-id", "subnet": "subnet-id", "vpc": "vpc-id"}[scope]
        for eni in api.ec2_find("eni", {eni_filter: [value]}):
            owner = classify_eni(eni)
            if owner.kind in _DIRECT_KINDS:
                continue
            for key, adder in self._eni_owner_cands(eni, owner).items():
                cands.setdefault(key, adder)

        def matches(sgs: Iterable[str], subnets: Iterable[Optional[str]], vpc_id: Optional[str]) -> bool:
            if scope == "sg":
                return value in sgs
            if scope == "subnet":
                return value in subnets
            return vpc_id == value

        for lb in api.load_balancers():
            if matches(lb.get("SecurityGroups", []),
                       [z.get("SubnetId") for z in lb.get("AvailabilityZones", [])], lb.get("VpcId")):
                cands.setdefault(lb["LoadBalancerArn"], partial(self.add_lb, lb))
        for clb in api.classic_lbs():
            if matches(clb.get("SecurityGroups", []), clb.get("Subnets", []), clb.get("VPCId")):
                cands.setdefault(f"clb:{clb['LoadBalancerName']}", partial(self.add_clb, clb))
        for db in api.db_instances():
            if matches(_db_sgs(db), [_db_subnet(db)], (db.get("DBSubnetGroup") or {}).get("VpcId")):
                cands.setdefault(db.get("DBInstanceArn") or db["DBInstanceIdentifier"], partial(self.add_db, db))
        vpc_subnets: Set[str] = set()
        if scope == "vpc":
            vpc_subnets = {s["SubnetId"] for s in api.ec2_find("subnet", {"vpc-id": [value]})}
        for fn in api.functions():
            cfg = fn.get("VpcConfig") or {}
            fn_subnets = cfg.get("SubnetIds") or []
            if not fn_subnets:
                continue
            fn_vpc = value if vpc_subnets & set(fn_subnets) else cfg.get("VpcId")
            if matches(cfg.get("SecurityGroupIds") or [], fn_subnets, fn_vpc):
                cands.setdefault(fn["FunctionArn"], partial(self.add_function, fn))
        return cands

    # ------------------------------------------------------------------ expanders
    def _expand_ec2(self, node: Node, nd: int) -> None:
        inst, iid = node.raw, node.key
        if self.opts.volumes:
            for bdm in inst.get("BlockDeviceMappings", []):
                vol_id = (bdm.get("Ebs") or {}).get("VolumeId")
                vol = self.api.ec2_get("volume", vol_id) if vol_id else None
                if vol:
                    self.g.add_edge(iid, self.add_volume(vol, place_like=node), bdm.get("DeviceName", ""),
                                    EDGE_ATTACH)
        profile_arn = (inst.get("IamInstanceProfile") or {}).get("Arn")
        if self.opts.iam and profile_arn:
            for role in self.api.instance_profile_roles(profile_arn):
                self.g.add_edge(iid, self.add_role(role), "instance profile", EDGE_ATTACH)

        asg_name = self.api.asg_name_of_instance(iid)
        asg = self.api.asg(asg_name) if asg_name else None
        if asg:
            self.g.add_edge(self._add_peer(partial(self.add_asg, asg), nd), iid, "", EDGE_ATTACH)

        ips = {addr["PrivateIpAddress"] for ni in inst.get("NetworkInterfaces", [])
               for addr in ni.get("PrivateIpAddresses", []) if addr.get("PrivateIpAddress")}
        self._link_target_groups(iid, lambda t: t.get("Id") == iid or t.get("Id") in ips, inst.get("VpcId"), nd)

        for clb in self.api.classic_lbs():
            if any(i.get("InstanceId") == iid for i in clb.get("Instances", [])):
                ck = self._add_peer(partial(self.add_clb, clb), nd)
                self.g.add_edge(ck, iid, self._clb_listener_label(clb), EDGE_LB)

        self._sg_peers(iid, node.security_groups, nd)

    def _expand_lambda(self, node: Node, nd: int) -> None:
        fn = node.raw
        if self.opts.iam and fn.get("Role"):
            self.g.add_edge(node.key, self.add_role({"Arn": fn["Role"]}), "execution role", EDGE_ATTACH)
        arn = node.key
        self._link_target_groups(arn, lambda t: (t.get("Id") or "").startswith(arn), None, nd)
        self._sg_peers(node.key, node.security_groups, nd)

    def _expand_lb(self, node: Node, nd: int) -> None:
        lb = node.raw
        for tg in self.api.target_groups():
            if lb["LoadBalancerArn"] in tg.get("LoadBalancerArns", []):
                tk = self.add_tg(tg)
                self._link_lb_to_tg(node.key, lb, tk, tg)
                self._add_tg_targets(tk, tg, nd)
        self._sg_peers(node.key, node.security_groups, nd)

    def _expand_clb(self, node: Node, nd: int) -> None:
        clb = node.raw
        for item in clb.get("Instances", []):
            inst = self.api.ec2_get("instance", item.get("InstanceId", ""))
            if inst:
                ik = self._add_peer(partial(self.add_instance, inst), nd)
                self.g.add_edge(node.key, ik, self._clb_listener_label(clb), EDGE_LB)
        self._sg_peers(node.key, node.security_groups, nd)

    def _expand_tg(self, node: Node, nd: int) -> None:
        tg = node.raw
        for lb_arn in tg.get("LoadBalancerArns", []):
            lb = self.api.load_balancer(lb_arn)
            if lb:
                self._link_lb_to_tg(self._add_peer(partial(self.add_lb, lb), nd), lb, node.key, tg)
        self._add_tg_targets(node.key, tg, nd)

    def _expand_asg(self, node: Node, nd: int) -> None:
        asg = node.raw
        for item in asg.get("Instances", []):
            inst = self.api.ec2_get("instance", item.get("InstanceId", ""))
            if inst:
                self.g.add_edge(node.key, self._add_peer(partial(self.add_instance, inst), nd), "", EDGE_ATTACH)
        for tg_arn in asg.get("TargetGroupARNs", []):
            tg = self.api.target_group(tg_arn)
            if not tg:
                continue
            tk = self.add_tg(tg)
            for lb_arn in tg.get("LoadBalancerArns", []):
                lb = self.api.load_balancer(lb_arn)
                if lb:
                    self._link_lb_to_tg(self._add_peer(partial(self.add_lb, lb), nd), lb, tk, tg)
            self._add_tg_targets(tk, tg, nd)
        for name in asg.get("LoadBalancerNames", []):
            clb = self._classic_by_name(name)
            if clb:
                self.g.add_edge(self._add_peer(partial(self.add_clb, clb), nd), node.key,
                                self._clb_listener_label(clb), EDGE_LB)

    def _expand_vpc(self, node: Node, nd: int) -> None:
        vpc_id = node.key
        for sn in self.api.ec2_find("subnet", {"vpc-id": [vpc_id]}):
            self.add_subnet(sn["SubnetId"])
        for igw in self.api.ec2_find("igw", {"attachment.vpc-id": [vpc_id]}):
            self.add_igw(igw)
        for nat in self.api.ec2_find("nat", {"vpc-id": [vpc_id]}):
            self.add_nat(nat)
        for adder in self._members("vpc", vpc_id).values():
            self._add_peer(adder, nd)

    def _expand_subnet(self, node: Node, nd: int) -> None:
        for adder in self._members("subnet", node.key).values():
            self._add_peer(adder, nd)

    def _expand_sg(self, node: Node, nd: int) -> None:
        for adder in self._members("sg", node.key).values():
            self.g.add_edge(node.key, self._add_peer(adder, nd), "member", EDGE_ATTACH)
        self._sg_peers(node.key, [node.key], nd)

    def _expand_ebs(self, node: Node, nd: int) -> None:
        for att in (node.raw or {}).get("Attachments", []):
            inst = self.api.ec2_get("instance", att.get("InstanceId", ""))
            if inst:
                ik = self._add_peer(partial(self.add_instance, inst), nd)
                self.g.add_edge(ik, node.key, att.get("Device", ""), EDGE_ATTACH)

    def _expand_nat(self, node: Node, nd: int) -> None:
        nat_id = node.key
        vpc_id = (node.raw or {}).get("VpcId")
        if vpc_id:
            for sid in self._subnets_routing_to(vpc_id, lambda r: r.get("NatGatewayId") == nat_id):
                self.add_subnet(sid)

    def _expand_igw(self, node: Node, nd: int) -> None:
        igw_id = node.key
        for att in (node.raw or {}).get("Attachments", []):
            if att.get("VpcId"):
                for sid in self._subnets_routing_to(att["VpcId"], lambda r: r.get("GatewayId") == igw_id):
                    self.add_subnet(sid)

    # ------------------------------------------------------------------ load balancers
    def _link_target_groups(self, target_key: str, match: Callable[[Dict[str, Any]], bool],
                            vpc_id: Optional[str], nd: int) -> None:
        """target_key を登録しているターゲットグループと、その LB を探して繋ぐ。"""
        if not self.opts.target_scan:
            return
        for tg in self.api.target_groups():
            if vpc_id and tg.get("VpcId") and tg["VpcId"] != vpc_id:
                continue
            hits = [th for th in self.api.target_health(tg["TargetGroupArn"]) if match(th.get("Target", {}))]
            if not hits:
                continue
            tk = self.add_tg(tg)
            for th in hits:
                self.g.add_edge(tk, target_key, self._target_label(tg, th), EDGE_LB)
            for lb_arn in tg.get("LoadBalancerArns", []):
                lb = self.api.load_balancer(lb_arn)
                if lb:
                    self._link_lb_to_tg(self._add_peer(partial(self.add_lb, lb), nd), lb, tk, tg)

    def _link_lb_to_tg(self, lb_key: str, lb: Dict[str, Any], tg_key: str, tg: Dict[str, Any]) -> None:
        tg_arn = tg["TargetGroupArn"]
        labels: List[str] = []
        for lis in self.api.listeners(lb["LoadBalancerArn"]):
            lis_label = f"{lis.get('Protocol', '')}:{lis.get('Port', '')}".strip(":")
            if tg_arn in _forward_targets(lis.get("DefaultActions", [])):
                labels.append(lis_label)
                continue
            for rule in self.api.rules(lis["ListenerArn"]):
                if not rule.get("IsDefault") and tg_arn in _forward_targets(rule.get("Actions", [])):
                    labels.append(f"{lis_label} {_rule_condition(rule)}")
                    break
        self.g.add_edge(lb_key, tg_key, join_limited(labels), EDGE_LB)

    def _add_tg_targets(self, tg_key: str, tg: Dict[str, Any], nd: int) -> None:
        ttype = tg.get("TargetType", "instance")
        for th in self.api.target_health(tg["TargetGroupArn"]):
            tid = (th.get("Target") or {}).get("Id", "")
            keys: List[str] = []
            if ttype == "instance":
                inst = self.api.ec2_get("instance", tid)
                if inst:
                    keys = [self._add_peer(partial(self.add_instance, inst), nd)]
            elif ttype == "ip":
                eni = self._eni_by_ip(tid, tg.get("VpcId"))
                if eni:
                    keys = [self._add_peer(a, nd) for a in self._eni_owner_cands(eni).values()]
                else:
                    keys = [self._add_cidr(f"{tid}/32" if ":" not in tid else f"{tid}/128", "IP target")]
            elif ttype == "lambda":
                fn = next((f for f in self.api.functions() if tid.startswith(f["FunctionArn"])), None)
                if fn:
                    keys = [self._add_peer(partial(self.add_function, fn), nd)]
            elif ttype == "alb":
                lb = self.api.load_balancer(tid)
                if lb:
                    keys = [self._add_peer(partial(self.add_lb, lb), nd)]
            for key in keys:
                self.g.add_edge(tg_key, key, self._target_label(tg, th), EDGE_LB)

    def _link_existing_lbs(self) -> None:
        """展開されなかった LB でも、転送先が図に載っていれば LB -> TG -> ターゲットを結ぶ。

        新しいノードは (TG 以外) 追加しない。VPC を起点にした図で転送経路を見せるため。
        """
        for node in list(self.g.nodes.values()):
            if node.key in self._expanded or node.raw is None:
                continue
            if node.kind == "lb":
                for tg in self.api.target_groups():
                    if node.key not in tg.get("LoadBalancerArns", []):
                        continue
                    for th in self.api.target_health(tg["TargetGroupArn"]):
                        target = self._existing_target_key(tg, th)
                        if target is not None:
                            tk = self.add_tg(tg)
                            self._link_lb_to_tg(node.key, node.raw, tk, tg)
                            self.g.add_edge(tk, target, self._target_label(tg, th), EDGE_LB)
            elif node.kind == "clb":
                for item in node.raw.get("Instances", []):
                    if item.get("InstanceId") in self.g.nodes:
                        self.g.add_edge(node.key, item["InstanceId"], self._clb_listener_label(node.raw), EDGE_LB)

    def _existing_target_key(self, tg: Dict[str, Any], th: Dict[str, Any]) -> Optional[str]:
        tid = (th.get("Target") or {}).get("Id", "")
        ttype = tg.get("TargetType", "instance")
        if ttype in ("instance", "alb"):
            return tid if tid in self.g.nodes else None
        if ttype == "lambda":
            return next((k for k, n in self.g.nodes.items() if n.kind == "lambda" and tid.startswith(k)), None)
        if ttype == "ip":
            eni = self._eni_by_ip(tid, tg.get("VpcId"))
            if eni:
                return next((k for k in self._eni_owner_cands(eni) if k in self.g.nodes), None)
        return None

    @staticmethod
    def _target_label(tg: Dict[str, Any], th: Dict[str, Any]) -> str:
        port = (th.get("Target") or {}).get("Port") or tg.get("Port")
        label = f"{tg['Protocol']}:{port}" if tg.get("Protocol") and port else ""
        state = (th.get("TargetHealth") or {}).get("State")
        if state and state != "healthy":
            label = f"{label} [{state}]".strip()
        return label

    @staticmethod
    def _clb_listener_label(clb: Dict[str, Any]) -> str:
        return join_limited(
            f"{d['Listener'].get('Protocol', '')}:{d['Listener'].get('LoadBalancerPort', '')}"
            for d in clb.get("ListenerDescriptions", []) if d.get("Listener")
        )

    # ------------------------------------------------------------------ security groups
    def _sg_peers(self, own_key: str, own_sgs: Iterable[str], nd: int) -> None:
        """own_sgs を参照する / own_sgs が参照する SG のメンバーを相手として追加する。"""
        own = set(own_sgs)
        if not own:
            return
        peer_sgs: Set[str] = set()
        for sg_id in own:
            sg = self.api.ec2_get("sg", sg_id)
            for perm in (sg or {}).get("IpPermissions", []):
                for pair in perm.get("UserIdGroupPairs", []):
                    if pair.get("GroupId"):
                        peer_sgs.add(pair["GroupId"])
            for other in self.api.ec2_find("sg", {"ip-permission.group-id": [sg_id]}):
                peer_sgs.add(other["GroupId"])

        for peer_sg in sorted(peer_sgs - own):
            cands = self._members("sg", peer_sg)
            cands.pop(own_key, None)
            if not cands:
                if self.api.ec2_get("sg", peer_sg) is None:
                    self._add_external_sg(peer_sg)
                continue
            new = [k for k in cands if k not in self.g.nodes]
            if len(new) > self.opts.max_peers:
                self._add_sg_summary(peer_sg, len(cands))
                continue
            for adder in cands.values():
                self._add_peer(adder, nd)

    def _add_sg_flows(self) -> None:
        members: Dict[str, List[str]] = defaultdict(list)
        for node in self.g.nodes.values():
            for sg in node.security_groups:
                members[sg].append(node.key)

        flows: Dict[Tuple[str, str], Set[str]] = defaultdict(set)
        for dst_sg in sorted(members):
            dst_keys = members[dst_sg]
            sg = self.api.ec2_get("sg", dst_sg)
            if not sg:
                continue
            for perm in sg.get("IpPermissions", []):
                port = format_port(perm)
                sources: List[str] = []
                for pair in perm.get("UserIdGroupPairs", []):
                    src_sg = pair.get("GroupId")
                    if src_sg and src_sg != dst_sg:  # 自己参照 (同じ SG 同士の通信) は省略
                        sources.extend(members.get(src_sg, []))
                if self.opts.cidr_sources:
                    for r in perm.get("IpRanges", []):
                        sources.append(self._add_cidr(r["CidrIp"], r.get("Description")))
                    for r in perm.get("Ipv6Ranges", []):
                        sources.append(self._add_cidr(r["CidrIpv6"], r.get("Description")))
                    for p in perm.get("PrefixListIds", []):
                        sources.append(self._add_prefix_list(p["PrefixListId"]))
                for src in sources:
                    for dst in dst_keys:
                        if src != dst:
                            flows[(src, dst)].add(port)

        for (src, dst), ports in flows.items():
            if self._has_lb_path(src, dst):
                continue  # LB -> TG -> ターゲットの転送として既に描かれている
            self.g.add_edge(src, dst, join_limited(sorted(ports, key=_port_sort_key)), EDGE_FLOW)

    def _has_lb_path(self, src: str, dst: str) -> bool:
        if self.g.has_edge(src, dst, EDGE_LB):
            return True
        return any(self.g.nodes[mid].kind == "tg" and self.g.has_edge(mid, dst, EDGE_LB)
                   for mid in self.g.successors(src, EDGE_LB))

    # ------------------------------------------------------------------ routing
    def _route_table_for(self, subnet_id: str, vpc_id: str) -> Optional[Dict[str, Any]]:
        main = None
        for rt in self.api.route_tables(vpc_id):
            for assoc in rt.get("Associations", []):
                if assoc.get("SubnetId") == subnet_id:
                    return rt
                if assoc.get("Main"):
                    main = rt
        return main

    def _subnets_routing_to(self, vpc_id: str, pred: Callable[[Dict[str, Any]], bool]) -> List[str]:
        out = []
        for sn in self.api.ec2_find("subnet", {"vpc-id": [vpc_id]}):
            rt = self._route_table_for(sn["SubnetId"], vpc_id)
            if rt and any(pred(r) for r in rt.get("Routes", [])):
                out.append(sn["SubnetId"])
        return out

    def _add_routes(self) -> None:
        done: Set[str] = set()
        while True:
            pending = [n for n in list(self.g.nodes.values()) if n.kind == "subnet" and n.key not in done]
            if not pending:
                return
            for sn in pending:
                done.add(sn.key)
                self._add_subnet_routes(sn)

    def _add_subnet_routes(self, sn: Node) -> None:
        vpc_id = (sn.raw or {}).get("VpcId")
        rt = self._route_table_for(sn.key, vpc_id) if vpc_id else None
        if rt is None:
            return
        targets: Dict[str, List[str]] = {}
        for route in rt.get("Routes", []):
            if route.get("State") == "blackhole":
                continue
            dest = (route.get("DestinationCidrBlock") or route.get("DestinationIpv6CidrBlock")
                    or route.get("DestinationPrefixListId") or "")
            if route.get("DestinationPrefixListId"):
                dest = self.api.prefix_list_name(dest) or dest
            key = self._route_target(route, vpc_id)
            if key:
                targets.setdefault(key, []).append(dest)
        sn.attrs["public"] = any(self.g.nodes[k].kind == "igw" for k in targets)
        sn.attrs["route_table"] = rt.get("RouteTableId")
        for key, dests in targets.items():
            self.g.add_edge(sn.key, key, join_limited(dests, 2), EDGE_ROUTE)

    def _route_target(self, route: Dict[str, Any], vpc_id: str) -> Optional[str]:
        gw = route.get("GatewayId") or ""
        if gw == "local":
            return None
        if gw.startswith("igw-"):
            igw = self.api.ec2_get("igw", gw) or {"InternetGatewayId": gw, "Attachments": [{"VpcId": vpc_id}]}
            return self.add_igw(igw)
        if gw.startswith("vpce-"):
            return self.add_vpce(gw)
        if gw.startswith("vgw-"):
            return self._add_simple(gw, "vgw", "VPN Gateway")
        if route.get("NatGatewayId"):
            nat = self.api.ec2_get("nat", route["NatGatewayId"])
            return self.add_nat(nat) if nat else self._add_simple(route["NatGatewayId"], "nat", "NAT Gateway", vpc_id)
        if route.get("TransitGatewayId"):
            return self._add_simple(route["TransitGatewayId"], "tgw", "Transit Gateway")
        if route.get("VpcPeeringConnectionId"):
            return self._add_simple(route["VpcPeeringConnectionId"], "pcx", "VPC Peering")
        if route.get("EgressOnlyInternetGatewayId"):
            return self._add_simple(route["EgressOnlyInternetGatewayId"], "eigw", "Egress-only IGW", vpc_id)
        if route.get("InstanceId"):
            inst = self.api.ec2_get("instance", route["InstanceId"])
            if inst:
                return self.add_instance(inst)
        if route.get("NetworkInterfaceId"):
            eni = self.api.ec2_get("eni", route["NetworkInterfaceId"])
            if eni:
                return next(iter(self._eni_owner_cands(eni).values()))()
        for field, label in (("LocalGatewayId", "Local Gateway"), ("CarrierGatewayId", "Carrier Gateway"),
                             ("CoreNetworkArn", "Cloud WAN")):
            if route.get(field):
                return self._add_simple(route[field], "gateway", label)
        return None
