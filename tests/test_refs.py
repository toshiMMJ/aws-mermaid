import pytest

from aws_mermaid.refs import Ref, RefError, parse_ref


@pytest.mark.parametrize("text,kind", [
    ("i-0123456789abcdef0", "instance"),
    ("vpc-0abc", "vpc"),
    ("subnet-0abc", "subnet"),
    ("sg-0abc", "sg"),
    ("vol-0abc", "volume"),
    ("eni-0abc", "eni"),
    ("nat-0abc", "nat"),
    ("igw-0abc", "igw"),
    ("db-ABCDEFGHIJKLMNOPQRSTUVWXYZ", "rds"),
])
def test_prefixes(text, kind):
    assert parse_ref(text) == Ref(kind, text)


@pytest.mark.parametrize("arn,expected", [
    ("arn:aws:ec2:ap-northeast-1:123456789012:instance/i-0abc",
     Ref("instance", "i-0abc", "ap-northeast-1")),
    ("arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/50dc6c495c0c9188",
     Ref("lb", "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/50dc6c495c0c9188",
         "us-east-1")),
    ("arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/my-classic",
     Ref("clb", "my-classic", "us-east-1")),
    ("arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/73e2d6bc24d8a067",
     Ref("tg", "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/73e2d6bc24d8a067",
         "us-east-1")),
    ("arn:aws:rds:eu-west-1:123456789012:db:mydb", Ref("rds", "mydb", "eu-west-1")),
    ("arn:aws:rds:eu-west-1:123456789012:cluster:aurora-1", Ref("rds_cluster", "aurora-1", "eu-west-1")),
    ("arn:aws:lambda:ap-northeast-1:123456789012:function:worker",
     Ref("lambda", "arn:aws:lambda:ap-northeast-1:123456789012:function:worker", "ap-northeast-1")),
    ("arn:aws:autoscaling:ap-northeast-1:123456789012:autoScalingGroup:uuid:autoScalingGroupName/web-asg",
     Ref("asg", "web-asg", "ap-northeast-1")),
])
def test_arns(arn, expected):
    assert parse_ref(arn) == expected


def test_type_hint_for_names():
    assert parse_ref("app-db", "rds") == Ref("rds", "app-db")
    assert parse_ref("worker", "lambda") == Ref("lambda", "worker")
    assert parse_ref("web", "alb") == Ref("lb", "web")
    assert parse_ref("cluster-1", "aurora") == Ref("rds_cluster", "cluster-1")
    # --type は ID のプレフィックスより優先 (vpc- で始まる Lambda 名など)
    assert parse_ref("vpc-cleaner", "lambda") == Ref("lambda", "vpc-cleaner")


def test_inline_type_prefix():
    assert parse_ref("rds:app-db") == Ref("rds", "app-db")
    assert parse_ref("Lambda:worker") == Ref("lambda", "worker")
    # 個別指定は --type より優先
    assert parse_ref("asg:web-asg", "rds") == Ref("asg", "web-asg")
    with pytest.raises(RefError):
        parse_ref("rds:")


@pytest.mark.parametrize("text", ["my-database", "", "arn:aws:s3:::bucket", "arn:bad"])
def test_errors(text):
    with pytest.raises(RefError):
        parse_ref(text)


def test_unknown_type_hint():
    with pytest.raises(RefError):
        parse_ref("x", "dynamodb")
