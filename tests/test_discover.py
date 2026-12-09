"""moto 上の検証環境 (conftest.py) で探索結果を確認する。"""

import pytest

from aws_mermaid.api import AwsApi, ResourceNotFound
from aws_mermaid.discover import Discoverer, Options
from aws_mermaid.model import EDGE_ATTACH, EDGE_FLOW, EDGE_LB, EDGE_ROUTE
from aws_mermaid.refs import parse_ref


def discover(session, *refs, **options):
    api = AwsApi(session)
    graph = Discoverer(api, Options(**options)).discover([parse_ref(*r) if isinstance(r, tuple)
                                                           else parse_ref(r) for r in refs])
    assert api.warnings == []
    return graph


def edge(graph, src, dst, kind=None):
    found = [e for e in graph.edges if e.src == src and e.dst == dst and (kind is None or e.kind == kind)]
    assert found, f"edge {src} -> {dst} ({kind}) not found"
    return found[0]


def kinds(graph):
    return sorted(n.kind for n in graph.nodes.values())


def test_instance_depth1(session, env):
    g = discover(session, env["web"])
    assert g.roots == [env["web"]]
    web = g.nodes[env["web"]]
    assert (web.name, web.subnet, web.vpc) == ("web-1", env["priv_a"], env["vpc"])

    # 直接の関連: ALB / TG (転送元), RDS (SG で通信先), EBS, IAM ロール
    for key in (env["alb"], env["tg"], env["db"], env["role"]):
        assert key in g.nodes
    assert any(n.kind == "ebs" for n in g.nodes.values())
    # Lambda は RDS の先 (2 ホップ) なので深さ 1 では載らない
    assert env["fn"] not in g.nodes

    assert edge(g, "internet", env["alb"], EDGE_FLOW).label == "tcp/443"
    assert edge(g, env["alb"], env["tg"], EDGE_LB).label == "HTTP:80"
    assert edge(g, env["tg"], env["web"], EDGE_LB).label == "HTTP:80"
    assert edge(g, env["web"], env["db"], EDGE_FLOW).label == "tcp/3306"
    assert edge(g, "cidr:203.0.113.0/24", env["web"], EDGE_FLOW).label == "tcp/22"
    assert "office" in g.nodes["cidr:203.0.113.0/24"].lines
    edge(g, env["web"], env["role"], EDGE_ATTACH)
    # ALB -> EC2 の SG 許可は TG 経由の転送として描くので、重複する直接の矢印は出さない
    assert not g.has_edge(env["alb"], env["web"], EDGE_FLOW)

    # 経路: private -> NAT (public-a) -> IGW
    assert edge(g, env["priv_a"], env["nat"], EDGE_ROUTE).label == "0.0.0.0/0"
    assert edge(g, env["pub_a"], env["igw"], EDGE_ROUTE).label == "0.0.0.0/0"
    assert g.nodes[env["nat"]].subnet == env["pub_a"]
    assert g.nodes[env["priv_a"]].attrs["public"] is False
    assert g.nodes[env["pub_a"]].attrs["public"] is True


def test_instance_depth2_reaches_lambda_via_rds(session, env):
    g = discover(session, env["web"], depth=2)
    assert env["fn"] in g.nodes
    assert edge(g, env["fn"], env["db"], EDGE_FLOW).label == "tcp/3306"
    assert g.nodes[env["fn"]].vpc == env["vpc"]


def test_depth0_only_placement(session, env):
    # 起点と配置先 (サブネット・経路) だけ。自身の SG で許可された CIDR は通信元として載る
    g = discover(session, env["web"], depth=0)
    assert kinds(g) == ["cidr", "ec2", "igw", "nat", "subnet", "subnet", "vpc"]


def test_vpc_root(session, env):
    g = discover(session, env["vpc"])
    for key in ("pub_a", "pub_c", "priv_a", "priv_c", "web", "alb", "db", "fn", "nat", "igw"):
        assert env[key] in g.nodes, key
    # NAT の ENI が汎用 ENI ノードとして重複しない
    assert not any(n.kind == "eni" for n in g.nodes.values())
    # VPC 起点でも LB -> TG -> EC2 の転送を結ぶ
    edge(g, env["alb"], env["tg"], EDGE_LB)
    edge(g, env["tg"], env["web"], EDGE_LB)
    assert not g.has_edge(env["alb"], env["web"], EDGE_FLOW)
    edge(g, env["fn"], env["db"], EDGE_FLOW)
    # 4 サブネットすべての経路
    for key in ("priv_a", "priv_c"):
        edge(g, env[key], env["nat"], EDGE_ROUTE)
    for key in ("pub_a", "pub_c"):
        edge(g, env[key], env["igw"], EDGE_ROUTE)


def test_rds_root_by_name(session, env):
    g = discover(session, ("app-db", "rds"))
    assert g.roots == [env["db"]]
    db = g.nodes[env["db"]]
    assert db.subnet == env["priv_a"]
    assert "mysql" in db.lines[0]
    edge(g, env["web"], env["db"], EDGE_FLOW)
    edge(g, env["fn"], env["db"], EDGE_FLOW)


def test_alb_root(session, env):
    g = discover(session, env["alb"])
    edge(g, env["alb"], env["tg"], EDGE_LB)
    edge(g, env["tg"], env["web"], EDGE_LB)
    edge(g, "internet", env["alb"], EDGE_FLOW)
    # 深さ 1 なので EC2 の先 (RDS) までは辿らない
    assert env["db"] not in g.nodes


def test_lambda_root(session, env):
    g = discover(session, env["fn"])
    edge(g, env["fn"], env["db"], EDGE_FLOW)
    edge(g, env["fn"], env["role"], EDGE_ATTACH)


def test_sg_root_lists_members_and_peers(session, env):
    g = discover(session, env["sg_db"])
    edge(g, env["sg_db"], env["db"], EDGE_ATTACH)
    # db-sg に通信を許可されている相手
    assert env["web"] in g.nodes and env["fn"] in g.nodes


def test_nat_root_finds_routing_subnets(session, env):
    g = discover(session, env["nat"])
    for key in ("priv_a", "priv_c"):
        edge(g, env[key], env["nat"], EDGE_ROUTE)


def test_target_group_root(session, env):
    g = discover(session, env["tg"])
    edge(g, env["alb"], env["tg"], EDGE_LB)
    edge(g, env["tg"], env["web"], EDGE_LB)


def test_volume_root(session, env):
    vol_id = session.client("ec2").describe_volumes(
        Filters=[{"Name": "attachment.instance-id", "Values": [env["web"]]}])["Volumes"][0]["VolumeId"]
    g = discover(session, vol_id)
    edge(g, env["web"], vol_id, EDGE_ATTACH)
    assert g.nodes[vol_id].subnet == env["priv_a"]


def test_eni_root_resolves_owner(session, env):
    eni_id = session.client("ec2").describe_network_interfaces(
        Filters=[{"Name": "attachment.instance-id", "Values": [env["web"]]}]
    )["NetworkInterfaces"][0]["NetworkInterfaceId"]
    g = discover(session, eni_id)
    assert g.roots == [env["web"]]


def test_max_peers_collapses_large_security_group(session, env):
    ec2 = session.client("ec2")
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=ami, InstanceType="t3.micro", MinCount=3, MaxCount=3,
                      SubnetId=env["priv_c"], SecurityGroupIds=[env["sg_web"]])
    g = discover(session, ("app-db", "rds"), max_peers=2)
    summary = g.nodes[f"sggroup:{env['sg_web']}"]
    assert summary.lines == ["4 resources (省略)"]
    assert env["web"] not in g.nodes
    assert edge(g, summary.key, env["db"], EDGE_FLOW).label == "tcp/3306"


def test_options_turn_off_parts(session, env):
    g = discover(session, env["web"], volumes=False, iam=False, routes=False, sg_flows=False)
    assert not any(n.kind in ("ebs", "iam_role", "igw", "internet") for n in g.nodes.values())
    assert not any(e.kind in (EDGE_ROUTE, EDGE_FLOW) for e in g.edges)
    # LB の転送は SG とは独立して残る
    edge(g, env["tg"], env["web"], EDGE_LB)


def test_no_cidr_sources(session, env):
    g = discover(session, env["web"], cidr_sources=False)
    assert not any(n.kind in ("internet", "cidr") for n in g.nodes.values())


def test_not_found(session, env):
    api = AwsApi(session)
    with pytest.raises(ResourceNotFound):
        Discoverer(api).discover([parse_ref("i-0123456789abcdef0")])
    with pytest.raises(ResourceNotFound):
        Discoverer(api).discover([parse_ref("missing-db", "rds")])


@pytest.fixture
def asg_env(session, env):
    ec2 = session.client("ec2")
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.create_launch_template(LaunchTemplateName="web-lt", LaunchTemplateData={
        "ImageId": ami, "InstanceType": "t3.micro", "SecurityGroupIds": [env["sg_web"]]})
    autoscaling = session.client("autoscaling")
    autoscaling.create_auto_scaling_group(
        AutoScalingGroupName="web-asg", LaunchTemplate={"LaunchTemplateName": "web-lt", "Version": "$Latest"},
        MinSize=2, MaxSize=4, DesiredCapacity=2, VPCZoneIdentifier=f"{env['priv_a']},{env['priv_c']}",
        TargetGroupARNs=[env["tg"]])
    group = autoscaling.describe_auto_scaling_groups(AutoScalingGroupNames=["web-asg"])["AutoScalingGroups"][0]
    return {"asg": group["AutoScalingGroupARN"], "instances": [i["InstanceId"] for i in group["Instances"]]}


def test_asg_root(session, env, asg_env):
    g = discover(session, ("web-asg", "asg"))
    assert g.roots == [asg_env["asg"]]
    assert g.nodes[asg_env["asg"]].vpc == env["vpc"]
    assert len(asg_env["instances"]) == 2
    for iid in asg_env["instances"]:
        edge(g, asg_env["asg"], iid, EDGE_ATTACH)
        edge(g, env["tg"], iid, EDGE_LB)
    edge(g, env["alb"], env["tg"], EDGE_LB)


def test_instance_in_asg_links_group(session, env, asg_env):
    g = discover(session, asg_env["instances"][0])
    edge(g, asg_env["asg"], asg_env["instances"][0], EDGE_ATTACH)
    edge(g, env["tg"], asg_env["instances"][0], EDGE_LB)


def test_classic_load_balancer(session, env):
    elb = session.client("elb")
    elb.create_load_balancer(LoadBalancerName="legacy", Subnets=[env["pub_a"]], SecurityGroups=[env["sg_alb"]],
                             Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80, "InstancePort": 80}])
    elb.register_instances_with_load_balancer(LoadBalancerName="legacy", Instances=[{"InstanceId": env["web"]}])

    g = discover(session, env["web"])
    assert edge(g, "clb:legacy", env["web"], EDGE_LB).label == "HTTP:80"
    g = discover(session, ("legacy", "clb"))
    edge(g, "clb:legacy", env["web"], EDGE_LB)
    edge(g, "internet", "clb:legacy", EDGE_FLOW)


def test_permission_errors_become_warnings(session, env):
    from botocore.exceptions import ClientError

    def denied(*_args, **_kwargs):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "not authorized"}}, "Describe")

    class DeniedPaginator:
        paginate = staticmethod(denied)

    api = AwsApi(session)
    api.client("iam").get_instance_profile = denied
    api.client("rds").get_paginator = lambda _op: DeniedPaginator()

    g = Discoverer(api).discover([parse_ref(env["web"])])
    # 取れなかった部分だけ欠け、残りは描ける
    assert env["role"] not in g.nodes and env["db"] not in g.nodes
    assert env["alb"] in g.nodes
    assert len(api.warnings) == 2 and all("AccessDenied" in w for w in api.warnings)
