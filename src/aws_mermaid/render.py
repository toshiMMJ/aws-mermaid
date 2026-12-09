"""Graph を Mermaid flowchart (および Markdown / HTML) に変換する。"""

from __future__ import annotations

import html
import json
import re
from collections import defaultdict
from typing import Dict, List, Optional

from .model import (
    CONTAINER_KINDS, EDGE_ATTACH, EDGE_FLOW, EDGE_LB, EDGE_ROUTE, SCOPE_EXTERNAL, SCOPE_GLOBAL, Graph, Node,
)

_SHAPES = {
    "rect": ('["', '"]'),
    "stadium": ('(["', '"])'),
    "subroutine": ('[["', '"]]'),
    "cylinder": ('[("', '")]'),
    "circle": ('(("', '"))'),
    "asym": ('>"', '"]'),
    "hexagon": ('{{"', '"}}'),
    "parallelogram": ('[/"', '"/]'),
    "trapezoid": ('[/"', '"\\]'),
}

# kind -> (形, クラス)
_KIND_STYLE = {
    "ec2": ("rect", "compute"),
    "asg": ("subroutine", "compute"),
    "lambda": ("trapezoid", "compute"),
    "ecs": ("rect", "compute"),
    "eks": ("rect", "compute"),
    "lb": ("hexagon", "network"),
    "clb": ("hexagon", "network"),
    "tg": ("parallelogram", "network"),
    "igw": ("stadium", "network"),
    "nat": ("subroutine", "network"),
    "vpce": ("stadium", "network"),
    "tgw": ("stadium", "network"),
    "pcx": ("stadium", "network"),
    "vgw": ("stadium", "network"),
    "eigw": ("stadium", "network"),
    "gateway": ("stadium", "network"),
    "eni": ("rect", "network"),
    "rds": ("cylinder", "database"),
    "elasticache": ("cylinder", "database"),
    "ebs": ("cylinder", "storage"),
    "efs": ("cylinder", "storage"),
    "iam_role": ("rect", "security"),
    "sg": ("rect", "security"),
    "sggroup": ("subroutine", "security"),
    "sgext": ("rect", "external"),
    "internet": ("circle", "external"),
    "cidr": ("asym", "external"),
    "pl": ("asym", "external"),
}

_CLASS_DEFS = {
    "compute": "fill:#FFF4E5,stroke:#ED7100,color:#232F3E",
    "network": "fill:#F4EFFF,stroke:#8C4FFF,color:#232F3E",
    "database": "fill:#EAF0FF,stroke:#3B48CC,color:#232F3E",
    "storage": "fill:#F1F8E9,stroke:#7AA116,color:#232F3E",
    "security": "fill:#FDECEE,stroke:#DD344C,color:#232F3E",
    "external": "fill:#F2F3F3,stroke:#545B64,color:#232F3E",
}

_CONTAINER_STYLES = {
    "region": "fill:#FFFFFF,stroke:#232F3E,stroke-width:1px",
    "vpc": "fill:#FBF9FF,stroke:#8C4FFF,stroke-width:2px",
    "az": "fill:#FFFFFF,stroke:#147EBA,stroke-dasharray:6 4",
    "public": "fill:#F2F8EB,stroke:#7AA116",
    "private": "fill:#EAF4FA,stroke:#147EBA",
    "subnet": "fill:#F7F7F7,stroke:#879196",
}

_ARROWS = {EDGE_FLOW: "-->", EDGE_LB: "==>", EDGE_ROUTE: "-.->", EDGE_ATTACH: "-.-"}
_LINK_STYLES = {
    EDGE_LB: "stroke:#8C4FFF",
    EDGE_ROUTE: "stroke:#879196",
    EDGE_ATTACH: "stroke:#879196",
}

_KIND_ORDER = {k: i for i, k in enumerate([
    "internet", "cidr", "pl", "sgext", "iam_role", "tgw", "pcx", "vgw", "gateway", "igw", "eigw", "vpce",
    "lb", "clb", "tg", "asg", "nat", "ec2", "ecs", "eks", "lambda", "ebs", "rds", "elasticache", "efs",
    "sg", "sggroup", "eni",
])}

# リソース ID のプレフィックス (これで始まる ID はそのまま Mermaid の ID にする)
_ID_PREFIXES = ("i-", "vpc-", "subnet-", "sg-", "vol-", "eni-", "nat-", "igw-", "vpce-", "tgw-", "pcx-",
                "vgw-", "eigw-", "fs-")


def escape(text: object) -> str:
    """Mermaid のラベル内で安全な文字列にする。"""
    return (str(text).replace("#", "#35;").replace('"', "#quot;")
            .replace("<", "#lt;").replace(">", "#gt;"))


class _Ids:
    def __init__(self) -> None:
        self._by_key: Dict[str, str] = {}
        self._used = {"region"}

    def get(self, key: str, hint: str) -> str:
        if key in self._by_key:
            return self._by_key[key]
        base = re.sub(r"[^A-Za-z0-9_]", "_", hint).strip("_")[:48] or "n"
        if not base[0].isalpha():
            base = "n_" + base
        candidate, i = base, 2
        while candidate in self._used:
            candidate, i = f"{base}_{i}", i + 1
        self._used.add(candidate)
        self._by_key[key] = candidate
        return candidate


def _node_hint(node: Node) -> str:
    if node.ident.startswith(_ID_PREFIXES):
        return node.ident
    return f"{node.kind}_{node.name}"


def _node_label(node: Node) -> str:
    parts = [f"<b>{escape(node.name)}</b>"]
    sub = node.type_label if node.type_label != node.name else ""
    if node.ident and node.ident != node.name:
        sub = f"{sub} · {node.ident}" if sub else node.ident
    if sub:
        parts.append(escape(sub))
    parts.extend(escape(line) for line in node.lines if line)
    return "<br/>".join(parts)


def _subnet_style(node: Node) -> str:
    public = node.attrs.get("public")
    return "public" if public is True else "private" if public is False else "subnet"


def _subnet_title(node: Node) -> str:
    public = node.attrs.get("public")
    prefix = "Public subnet" if public is True else "Private subnet" if public is False else "Subnet"
    title = f"{prefix}: {node.name}"
    if node.name != node.key:
        title += f" ({node.key})"
    if node.lines and node.lines[0]:
        title += f" · {node.lines[0]}"
    return title


def _vpc_title(node: Node) -> str:
    title = f"VPC: {node.name}"
    if node.name != node.key:
        title += f" ({node.key})"
    if node.lines:
        title += f" · {node.lines[0]}"
    return title


def _sort(nodes: List[Node]) -> List[Node]:
    return sorted(nodes, key=lambda n: (_KIND_ORDER.get(n.kind, 99), n.name, n.key))


def render_mermaid(graph: Graph, direction: str = "LR", group_by_az: bool = True) -> str:
    ids = _Ids()
    # 既定の折り返し幅 (200px) だとリソース ID が途中で折り返されて読みにくい
    out: List[str] = ['%%{init: {"flowchart": {"wrappingWidth": 400}}}%%', f"flowchart {direction}"]
    container_ids: Dict[str, str] = {}   # vpc/subnet キー -> subgraph ID
    container_styles: Dict[str, str] = {}

    resources = [n for n in graph.nodes.values() if n.kind not in CONTAINER_KINDS]
    for n in resources:  # 配置先が欠けていたら 1 つ上の階層に置く
        if n.subnet and n.subnet not in graph.nodes:
            n.subnet = None
        if n.vpc and n.vpc not in graph.nodes:
            n.vpc = None

    external = _sort([n for n in resources if n.scope == SCOPE_EXTERNAL])
    global_ = _sort([n for n in resources if n.scope == SCOPE_GLOBAL])
    regional = [n for n in resources if n.scope not in (SCOPE_EXTERNAL, SCOPE_GLOBAL)]
    region_level = _sort([n for n in regional if not n.vpc])
    by_vpc: Dict[str, List[Node]] = defaultdict(list)
    by_subnet: Dict[str, List[Node]] = defaultdict(list)
    for n in regional:
        if n.subnet:
            by_subnet[n.subnet].append(n)
        elif n.vpc:
            by_vpc[n.vpc].append(n)

    vpcs = sorted((n for n in graph.nodes.values() if n.kind == "vpc"), key=lambda n: (n.name, n.key))
    subnets_by_vpc: Dict[str, List[Node]] = defaultdict(list)
    for n in graph.nodes.values():
        if n.kind == "subnet":
            subnets_by_vpc[n.vpc or ""].append(n)

    def emit_node(n: Node, indent: str) -> None:
        shape, _ = _KIND_STYLE.get(n.kind, ("rect", "network"))
        left, right = _SHAPES[shape]
        out.append(f"{indent}{ids.get(n.key, _node_hint(n))}{left}{_node_label(n)}{right}")

    def emit_subnet(sn: Node, indent: str) -> None:
        sid = ids.get(sn.key, sn.key)
        container_ids[sn.key] = sid
        container_styles[sid] = _subnet_style(sn)
        members = _sort(by_subnet.get(sn.key, []))
        if not members:  # 空の subgraph は Mermaid で枠が崩れるので、ノードとして描く
            out.append(f'{indent}{sid}["{escape(_subnet_title(sn))}"]')
            return
        out.append(f'{indent}subgraph {sid}["{escape(_subnet_title(sn))}"]')
        for n in members:
            emit_node(n, indent + "  ")
        out.append(f"{indent}end")

    for n in external + global_:
        emit_node(n, "  ")

    out.append(f'  subgraph region["{escape("AWS Cloud · " + (graph.region or "region"))}"]')
    container_styles["region"] = "region"
    for n in region_level:
        emit_node(n, "    ")
    for vpc in vpcs:
        vid = ids.get(vpc.key, vpc.key)
        container_ids[vpc.key] = vid
        container_styles[vid] = "vpc"
        subnets = sorted(subnets_by_vpc.get(vpc.key, []), key=lambda s: (s.az or "", s.name, s.key))
        if not subnets and not by_vpc.get(vpc.key):
            out.append(f'    {vid}["{escape(_vpc_title(vpc))}"]')
            continue
        out.append(f'    subgraph {vid}["{escape(_vpc_title(vpc))}"]')
        for n in _sort(by_vpc.get(vpc.key, [])):
            emit_node(n, "      ")
        if group_by_az:
            by_az: Dict[str, List[Node]] = defaultdict(list)
            for sn in subnets:
                by_az[sn.az or "?"].append(sn)
            for az in sorted(by_az):
                aid = ids.get(f"az:{vpc.key}:{az}", f"az_{vpc.key}_{az}")
                container_styles[aid] = "az"
                out.append(f'      subgraph {aid}["{escape("AZ " + az)}"]')
                for sn in by_az[az]:
                    emit_subnet(sn, "        ")
                out.append("      end")
        else:
            for sn in subnets:
                emit_subnet(sn, "      ")
        out.append("    end")
    out.append("  end")

    def endpoint(key: str) -> Optional[str]:
        if key in container_ids:
            return container_ids[key]
        node = graph.nodes.get(key)
        if node is None or node.kind in CONTAINER_KINDS:
            return None
        return ids.get(key, _node_hint(node))

    # 辺
    link_groups: Dict[str, List[int]] = defaultdict(list)
    index = 0
    for edge in graph.edges:
        src, dst = endpoint(edge.src), endpoint(edge.dst)
        if not src or not dst:
            continue
        arrow = _ARROWS.get(edge.kind, "-->")
        label = f'|"{escape(edge.label)}"|' if edge.label else ""
        out.append(f"  {src} {arrow}{label} {dst}")
        if edge.kind in _LINK_STYLES:
            link_groups[edge.kind].append(index)
        index += 1

    # スタイル
    for cls, style in _CLASS_DEFS.items():
        out.append(f"  classDef {cls} {style}")
    by_class: Dict[str, List[str]] = defaultdict(list)
    for n in resources:
        by_class[_KIND_STYLE.get(n.kind, ("rect", "network"))[1]].append(ids.get(n.key, _node_hint(n)))
    for cls in _CLASS_DEFS:
        if by_class.get(cls):
            out.append(f"  class {','.join(sorted(by_class[cls]))} {cls}")
    for sid, style_name in container_styles.items():
        out.append(f"  style {sid} {_CONTAINER_STYLES[style_name]}")
    for key in graph.roots:  # 起点を太枠で強調
        rid = endpoint(key)
        if rid:
            out.append(f"  style {rid} stroke-width:4px")
    for kind, indices in link_groups.items():
        out.append(f"  linkStyle {','.join(map(str, indices))} {_LINK_STYLES[kind]}")
    return "\n".join(out) + "\n"


_LEGEND = """\
| 線 | 意味 |
|---|---|
| `A --> B` 実線 | セキュリティグループで A から B への通信が許可されている (ラベルはポート) |
| `A ==> B` 太線 | ロードバランサー → ターゲットグループ → ターゲットの転送 |
| `A -.-> B` 点線矢印 | サブネットのルートテーブルの経路 (ラベルは宛先 CIDR) |
| `A -.- B` 点線 | アタッチ・所属 (EBS, IAM ロール, Auto Scaling など) |

太枠のノードが起点リソースです。
"""


def to_markdown(mermaid: str, title: str, legend: bool = True) -> str:
    parts = [f"# {title}", "", "```mermaid", mermaid.rstrip("\n"), "```", ""]
    if legend:
        parts += [_LEGEND]
    return "\n".join(parts)


def to_html(mermaid: str, title: str) -> str:
    # </script> による脱出を防ぐ
    source = json.dumps(mermaid).replace("</", "<\\/")
    return f"""<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 24px; color: #232F3E; }}
  h1 {{ font-size: 18px; }}
  #diagram svg {{ max-width: 100%; height: auto; }}
  #error {{ color: #D13212; white-space: pre-wrap; }}
  details {{ margin-top: 24px; }}
  pre {{ background: #F2F3F3; padding: 12px; overflow: auto; }}
</style>
</head>
<body>
<h1>{html.escape(title)}</h1>
<div id="diagram"></div>
<div id="error"></div>
<details><summary>Mermaid ソース</summary><pre id="source"></pre></details>
<script type="module">
  import mermaid from "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs";
  const source = {source};
  document.getElementById("source").textContent = source;
  mermaid.initialize({{ startOnLoad: false, maxEdges: 2000, maxTextSize: 500000, flowchart: {{ htmlLabels: true }} }});
  try {{
    const {{ svg }} = await mermaid.render("aws-diagram", source);
    document.getElementById("diagram").innerHTML = svg;
  }} catch (e) {{
    document.getElementById("error").textContent = String(e);
  }}
</script>
</body>
</html>
"""
