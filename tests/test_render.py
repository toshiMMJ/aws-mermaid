import re

from aws_mermaid.discover import format_port, join_limited
from aws_mermaid.model import EDGE_FLOW, EDGE_LB, EDGE_ROUTE, SCOPE_EXTERNAL, Graph, Node
from aws_mermaid.render import escape, render_mermaid, to_html, to_markdown

NODE_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")


def sample_graph() -> Graph:
    g = Graph("ap-northeast-1")
    g.add_node(Node("vpc-1", "vpc", "VPC", "main", ident="vpc-1", lines=["10.0.0.0/16"]))
    sn = g.add_node(Node("subnet-1", "subnet", "Subnet", "app", ident="subnet-1", lines=["10.0.1.0/24"],
                         az="ap-northeast-1a", vpc="vpc-1"))
    sn.attrs["public"] = False
    g.add_node(Node("subnet-2", "subnet", "Subnet", "spare", ident="subnet-2", lines=["10.0.2.0/24"],
                    az="ap-northeast-1c", vpc="vpc-1"))
    g.add_node(Node("i-1", "ec2", "EC2", 'web "#1" <prod>', ident="i-1", vpc="vpc-1", subnet="subnet-1"))
    g.add_node(Node("arn:lb", "lb", "ALB", "web-alb", vpc="vpc-1"))
    g.add_node(Node("internet", "internet", "Internet", "Internet", scope=SCOPE_EXTERNAL))
    g.add_node(Node("igw-1", "igw", "Internet Gateway", "igw-1", ident="igw-1", vpc="vpc-1"))
    g.add_edge("internet", "arn:lb", "tcp/443", EDGE_FLOW)
    g.add_edge("arn:lb", "i-1", "HTTP:80", EDGE_LB)
    g.add_edge("subnet-1", "igw-1", "0.0.0.0/0", EDGE_ROUTE)
    g.add_edge("subnet-2", "igw-1", "0.0.0.0/0", EDGE_ROUTE)
    g.add_root("i-1")
    return g


def test_escape():
    assert escape('a"b<c>#d') == "a#quot;b#lt;c#gt;#35;d"


def test_render_structure():
    text = render_mermaid(sample_graph())
    lines = text.splitlines()
    assert lines[0].startswith("%%{init:")
    assert lines[1] == "flowchart LR"
    # subgraph と end の数が揃っている
    assert len(re.findall(r"^\s*subgraph ", text, re.M)) == len(re.findall(r"^\s*end$", text, re.M))
    # Region > VPC > AZ > サブネット > EC2 の入れ子順
    order = ["subgraph region", "subgraph vpc_1", "subgraph az_vpc_1_ap_northeast_1a",
             'subgraph subnet_1["Private subnet: app (subnet-1) · 10.0.1.0/24"]', "i_1["]
    positions = [text.index(s) for s in order]
    assert positions == sorted(positions)
    # 空のサブネットはノードとして描く
    assert 'subnet_2["Subnet: spare (subnet-2) · 10.0.2.0/24"]' in text
    assert "subgraph subnet_2" not in text
    # ラベルのエスケープ
    assert "web #quot;#35;1#quot; #lt;prod#gt;" in text
    # 辺: 種類ごとの矢印
    assert 'internet_Internet -->|"tcp/443"| lb_web_alb' in text
    assert 'lb_web_alb ==>|"HTTP:80"| i_1' in text
    assert 'subnet_1 -.->|"0.0.0.0/0"| igw_1' in text
    # 起点の強調と linkStyle
    assert "style i_1 stroke-width:4px" in text
    assert "linkStyle 1 stroke:#8C4FFF" in text
    assert "linkStyle 2,3 stroke:#879196" in text


def test_node_ids_are_safe():
    text = render_mermaid(sample_graph())
    for match in re.finditer(r"^\s+([^\s\[\(\{>]+)[\[\(\{>]\"", text, re.M):
        assert NODE_ID.match(match.group(1)), match.group(1)


def test_no_az_grouping_and_direction():
    text = render_mermaid(sample_graph(), direction="TB", group_by_az=False)
    assert "flowchart TB" in text
    assert "az_" not in text


def test_markdown_and_html_wrappers():
    mmd = render_mermaid(sample_graph())
    md = to_markdown(mmd, "title")
    assert md.startswith("# title\n\n```mermaid\n%%{init:")
    assert "```\n" in md
    page = to_html("x </script> y", "t<1>")
    assert "<\\/script>" in page and "</script> y" not in page
    assert "<title>t&lt;1&gt;</title>" in page


def test_format_port():
    assert format_port({"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443}) == "tcp/443"
    assert format_port({"IpProtocol": "tcp", "FromPort": 1024, "ToPort": 2048}) == "tcp/1024-2048"
    assert format_port({"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535}) == "tcp/all"
    assert format_port({"IpProtocol": "-1"}) == "all"
    assert format_port({"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1}) == "icmp"
    assert format_port({"IpProtocol": "17", "FromPort": 53, "ToPort": 53}) == "udp/53"


def test_join_limited():
    assert join_limited(["a", "b", "a"]) == "a, b"
    assert join_limited(["a", "b", "c", "d", "e"], 3) == "a, b, c +2"
