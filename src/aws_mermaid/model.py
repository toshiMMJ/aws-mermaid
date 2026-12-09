"""構成図のグラフモデル。AWS API にも Mermaid にも依存しない。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

# 描画上の配置スコープ
SCOPE_REGION = "region"      # リージョン内 (VPC / サブネットは vpc, subnet で指定)
SCOPE_GLOBAL = "global"      # IAM などリージョン外
SCOPE_EXTERNAL = "external"  # インターネット、CIDR など AWS 外

# エッジの種類
EDGE_FLOW = "flow"      # セキュリティグループで許可された通信
EDGE_LB = "lb"          # ロードバランサーの転送
EDGE_ROUTE = "route"    # ルートテーブルの経路
EDGE_ATTACH = "attach"  # アタッチ・所属 (EBS, IAM ロール, ASG など)

# コンテナとして描画する種類 (ノードとしては描かない)
CONTAINER_KINDS = frozenset({"vpc", "subnet"})


@dataclass
class Node:
    key: str                         # グラフ内で一意なキー (リソース ID や ARN)
    kind: str                        # ec2, lb, rds, subnet, vpc ...
    type_label: str                  # 図に出す種類名 (EC2, ALB ...)
    name: str                        # 表示名 (Name タグ等)
    ident: str = ""                  # 短い ID (i-xxx 等)。name と同じなら省略表示
    lines: List[str] = field(default_factory=list)
    scope: str = SCOPE_REGION
    vpc: Optional[str] = None        # 所属 VPC ノードのキー
    subnet: Optional[str] = None     # 所属サブネットノードのキー
    az: Optional[str] = None
    security_groups: List[str] = field(default_factory=list)
    attrs: Dict[str, Any] = field(default_factory=dict)
    raw: Any = field(default=None, repr=False, compare=False)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key": self.key,
            "kind": self.kind,
            "type": self.type_label,
            "name": self.name,
            "ident": self.ident,
            "lines": list(self.lines),
            "scope": self.scope,
            "vpc": self.vpc,
            "subnet": self.subnet,
            "az": self.az,
            "security_groups": list(self.security_groups),
            "attrs": dict(self.attrs),
        }


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    label: str = ""
    kind: str = EDGE_FLOW

    def to_dict(self) -> Dict[str, Any]:
        return {"src": self.src, "dst": self.dst, "label": self.label, "kind": self.kind}


class Graph:
    def __init__(self, region: str = "") -> None:
        self.region = region
        self.nodes: Dict[str, Node] = {}
        self.edges: List[Edge] = []
        self.roots: List[str] = []
        self._edge_set: Set[Edge] = set()

    def add_node(self, node: Node) -> Node:
        """同じキーが既にあれば既存ノードを返す (上書きしない)。"""
        existing = self.nodes.get(node.key)
        if existing is not None:
            return existing
        self.nodes[node.key] = node
        return node

    def add_edge(self, src: str, dst: str, label: str = "", kind: str = EDGE_FLOW) -> None:
        if src == dst:
            return
        edge = Edge(src, dst, label, kind)
        if edge not in self._edge_set:
            self._edge_set.add(edge)
            self.edges.append(edge)

    def add_root(self, key: str) -> None:
        if key not in self.roots:
            self.roots.append(key)

    def has_edge(self, src: str, dst: str, kind: Optional[str] = None) -> bool:
        return any(e.src == src and e.dst == dst and (kind is None or e.kind == kind) for e in self.edges)

    def successors(self, key: str, kind: Optional[str] = None) -> List[str]:
        return [e.dst for e in self.edges if e.src == key and (kind is None or e.kind == kind)]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "region": self.region,
            "roots": list(self.roots),
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges],
        }
