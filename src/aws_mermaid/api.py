"""探索に必要な describe 系 API をまとめた、キャッシュ付きの boto3 ラッパー。

- 同じ呼び出しは 1 回の実行中にキャッシュされる。
- 補助的な情報の取得に失敗した場合 (権限不足など) は警告を記録して空を返す。
  起点リソースが見つからない場合だけ ResourceNotFound を送出する。
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from botocore.config import Config
from botocore.exceptions import ClientError

log = logging.getLogger(__name__)

_LIVE_INSTANCE_STATES = ["pending", "running", "shutting-down", "stopping", "stopped"]

# kind -> (operation, result key, id field, ids parameter, filters parameter)
_EC2_TYPES: Dict[str, Tuple[str, str, str, str, str]] = {
    "instance": ("describe_instances", "Reservations", "InstanceId", "InstanceIds", "Filters"),
    "subnet": ("describe_subnets", "Subnets", "SubnetId", "SubnetIds", "Filters"),
    "vpc": ("describe_vpcs", "Vpcs", "VpcId", "VpcIds", "Filters"),
    "sg": ("describe_security_groups", "SecurityGroups", "GroupId", "GroupIds", "Filters"),
    "eni": ("describe_network_interfaces", "NetworkInterfaces", "NetworkInterfaceId",
            "NetworkInterfaceIds", "Filters"),
    "nat": ("describe_nat_gateways", "NatGateways", "NatGatewayId", "NatGatewayIds", "Filter"),
    "igw": ("describe_internet_gateways", "InternetGateways", "InternetGatewayId",
            "InternetGatewayIds", "Filters"),
    "volume": ("describe_volumes", "Volumes", "VolumeId", "VolumeIds", "Filters"),
    "rtb": ("describe_route_tables", "RouteTables", "RouteTableId", "RouteTableIds", "Filters"),
    "vpce": ("describe_vpc_endpoints", "VpcEndpoints", "VpcEndpointId", "VpcEndpointIds", "Filters"),
}


class ResourceNotFound(Exception):
    pass


def _error_code(err: ClientError) -> str:
    return err.response.get("Error", {}).get("Code", "")


def _is_not_found(err: ClientError) -> bool:
    code = _error_code(err)
    return "NotFound" in code or code in {"ResourceNotFoundException", "ValidationError"}


class AwsApi:
    def __init__(self, session: Any) -> None:
        self.session = session
        self.region: str = session.region_name or ""
        self._clients: Dict[str, Any] = {}
        self._memo: Dict[Any, Any] = {}
        self._by_id: Dict[str, Dict[str, Any]] = {kind: {} for kind in _EC2_TYPES}
        self.warnings: List[str] = []

    # ------------------------------------------------------------------ 基盤
    def client(self, service: str) -> Any:
        if service not in self._clients:
            config = Config(retries={"mode": "adaptive", "max_attempts": 8})
            self._clients[service] = self.session.client(service, config=config)
        return self._clients[service]

    def warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)
            log.warning(message)

    def _list(self, service: str, op: str, key: str, **kwargs: Any) -> List[Any]:
        client = self.client(service)
        log.debug("%s.%s %s", service, op, kwargs)
        if client.can_paginate(op):
            items: List[Any] = []
            for page in client.get_paginator(op).paginate(**kwargs):
                items.extend(page.get(key, []))
            return items
        return list(getattr(client, op)(**kwargs).get(key, []))

    def _memoize(self, key: Any, fetch: Callable[[], Any]) -> Any:
        if key not in self._memo:
            self._memo[key] = fetch()
        return self._memo[key]

    def _safe(self, what: str, fetch: Callable[[], Any], default: Any) -> Any:
        try:
            return fetch()
        except ClientError as err:
            message = err.response.get("Error", {}).get("Message", "")
            self.warn(f"{what} を取得できませんでした: {_error_code(err)} {message}".strip())
            return default

    # ------------------------------------------------------------------ EC2
    def _ec2_describe(self, kind: str, **kwargs: Any) -> List[Dict[str, Any]]:
        op, key, id_field, _, _ = _EC2_TYPES[kind]
        items = self._list("ec2", op, key, **kwargs)
        if kind == "instance":
            items = [inst for res in items for inst in res.get("Instances", [])]
        if kind == "nat":
            items = [n for n in items if n.get("State") not in ("deleted", "deleting", "failed")]
        for item in items:
            self._by_id[kind][item[id_field]] = item
        return items

    def ec2_get(self, kind: str, rid: str, required: bool = False) -> Optional[Dict[str, Any]]:
        """ID で 1 件取得する。required=True のとき見つからなければ ResourceNotFound。"""
        cache = self._by_id[kind]
        if rid in cache:
            return cache[rid]
        memo_key = ("ec2_get", kind, rid)
        if memo_key in self._memo and not required:
            return self._memo[memo_key]
        ids_param = _EC2_TYPES[kind][3]
        try:
            self._ec2_describe(kind, **{ids_param: [rid]})
        except ClientError as err:
            if required:
                if _is_not_found(err):
                    raise ResourceNotFound(rid) from err
                raise
            if not _is_not_found(err):
                message = err.response.get("Error", {}).get("Message", "")
                self.warn(f"{rid} を取得できませんでした: {_error_code(err)} {message}".strip())
        result = cache.get(rid)
        self._memo[memo_key] = result
        if result is None and required:
            raise ResourceNotFound(rid)
        return result

    def ec2_find(self, kind: str, filters: Dict[str, Iterable[str]]) -> List[Dict[str, Any]]:
        """フィルタで検索する (結果はキャッシュ)。"""
        flt = dict(filters)
        if kind == "instance" and "instance-state-name" not in flt:
            flt["instance-state-name"] = _LIVE_INSTANCE_STATES
        frozen = tuple(sorted((k, tuple(v)) for k, v in flt.items()))
        param = _EC2_TYPES[kind][4]
        api_filters = [{"Name": k, "Values": list(v)} for k, v in flt.items()]
        return self._memoize(
            ("ec2_find", kind, frozen),
            lambda: self._safe(f"{kind} ({dict(frozen)})",
                               lambda: self._ec2_describe(kind, **{param: api_filters}), []),
        )

    def route_tables(self, vpc_id: str) -> List[Dict[str, Any]]:
        return self.ec2_find("rtb", {"vpc-id": [vpc_id]})

    def prefix_list_name(self, pl_id: str) -> Optional[str]:
        def fetch() -> Optional[str]:
            items = self._safe(
                pl_id,
                lambda: self._list("ec2", "describe_managed_prefix_lists", "PrefixLists",
                                   PrefixListIds=[pl_id]),
                [],
            )
            return items[0].get("PrefixListName") if items else None
        return self._memoize(("prefix_list", pl_id), fetch)

    # ------------------------------------------------------------------ ELB
    def load_balancers(self) -> List[Dict[str, Any]]:
        return self._memoize(("lbs",), lambda: self._safe(
            "ELBv2 ロードバランサー",
            lambda: self._list("elbv2", "describe_load_balancers", "LoadBalancers"), []))

    def load_balancer(self, arn: str, required: bool = False) -> Optional[Dict[str, Any]]:
        for lb in self.load_balancers():
            if lb["LoadBalancerArn"] == arn:
                return lb
        if required:
            raise ResourceNotFound(arn)
        return None

    def load_balancer_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        return next((lb for lb in self.load_balancers() if lb["LoadBalancerName"] == name), None)

    def target_groups(self) -> List[Dict[str, Any]]:
        return self._memoize(("tgs",), lambda: self._safe(
            "ターゲットグループ",
            lambda: self._list("elbv2", "describe_target_groups", "TargetGroups"), []))

    def target_group(self, arn: str, required: bool = False) -> Optional[Dict[str, Any]]:
        for tg in self.target_groups():
            if tg["TargetGroupArn"] == arn:
                return tg
        if required:
            raise ResourceNotFound(arn)
        return None

    def target_health(self, tg_arn: str) -> List[Dict[str, Any]]:
        return self._memoize(("tg_health", tg_arn), lambda: self._safe(
            f"{tg_arn} のターゲット",
            lambda: self._list("elbv2", "describe_target_health", "TargetHealthDescriptions",
                               TargetGroupArn=tg_arn), []))

    def listeners(self, lb_arn: str) -> List[Dict[str, Any]]:
        return self._memoize(("listeners", lb_arn), lambda: self._safe(
            f"{lb_arn} のリスナー",
            lambda: self._list("elbv2", "describe_listeners", "Listeners", LoadBalancerArn=lb_arn), []))

    def rules(self, listener_arn: str) -> List[Dict[str, Any]]:
        return self._memoize(("rules", listener_arn), lambda: self._safe(
            f"{listener_arn} のルール",
            lambda: self._list("elbv2", "describe_rules", "Rules", ListenerArn=listener_arn), []))

    def classic_lbs(self) -> List[Dict[str, Any]]:
        return self._memoize(("clbs",), lambda: self._safe(
            "Classic Load Balancer",
            lambda: self._list("elb", "describe_load_balancers", "LoadBalancerDescriptions"), []))

    # ------------------------------------------------------------------ RDS
    def db_instances(self) -> List[Dict[str, Any]]:
        return self._memoize(("dbs",), lambda: self._safe(
            "RDS インスタンス", lambda: self._list("rds", "describe_db_instances", "DBInstances"), []))

    def db_clusters(self) -> List[Dict[str, Any]]:
        return self._memoize(("db_clusters",), lambda: self._safe(
            "RDS クラスター", lambda: self._list("rds", "describe_db_clusters", "DBClusters"), []))

    # ------------------------------------------------------------------ Lambda
    def functions(self) -> List[Dict[str, Any]]:
        return self._memoize(("functions",), lambda: self._safe(
            "Lambda 関数", lambda: self._list("lambda", "list_functions", "Functions"), []))

    def function(self, name_or_arn: str) -> Dict[str, Any]:
        try:
            return self.client("lambda").get_function(FunctionName=name_or_arn)["Configuration"]
        except ClientError as err:
            if _is_not_found(err):
                raise ResourceNotFound(name_or_arn) from err
            raise

    # ------------------------------------------------------------------ Auto Scaling
    def asg_name_of_instance(self, instance_id: str) -> Optional[str]:
        items = self._memoize(("asg_inst", instance_id), lambda: self._safe(
            f"{instance_id} の Auto Scaling グループ",
            lambda: self._list("autoscaling", "describe_auto_scaling_instances",
                               "AutoScalingInstances", InstanceIds=[instance_id]), []))
        return items[0]["AutoScalingGroupName"] if items else None

    def asg(self, name: str, required: bool = False) -> Optional[Dict[str, Any]]:
        items = self._memoize(("asg", name), lambda: self._safe(
            f"Auto Scaling グループ {name}",
            lambda: self._list("autoscaling", "describe_auto_scaling_groups",
                               "AutoScalingGroups", AutoScalingGroupNames=[name]), []))
        if not items and required:
            raise ResourceNotFound(name)
        return items[0] if items else None

    # ------------------------------------------------------------------ IAM
    def instance_profile_roles(self, profile_arn: str) -> List[Dict[str, Any]]:
        name = profile_arn.rsplit("/", 1)[-1]
        return self._memoize(("profile", name), lambda: self._safe(
            f"インスタンスプロファイル {name}",
            lambda: self.client("iam").get_instance_profile(InstanceProfileName=name)
            ["InstanceProfile"].get("Roles", []), []))

    # ------------------------------------------------------------------ ElastiCache
    def cache_cluster(self, cluster_id: str) -> Optional[Dict[str, Any]]:
        items = self._memoize(("cache", cluster_id), lambda: self._safe(
            f"ElastiCache {cluster_id}",
            lambda: self._list("elasticache", "describe_cache_clusters", "CacheClusters",
                               CacheClusterId=cluster_id), []))
        return items[0] if items else None
