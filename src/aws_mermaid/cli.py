"""コマンドラインインターフェース。"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from typing import List, Optional

from . import __version__
from .refs import TYPE_ALIASES, RefError, parse_ref

EXAMPLES = """\
例:
  aws-mermaid i-0123456789abcdef0
  aws-mermaid i-0123456789abcdef0 --depth 2 -o web.md
  aws-mermaid vpc-0abc1234 --region ap-northeast-1 -o vpc.html
  aws-mermaid arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:loadbalancer/app/my-alb/0123abcd
  aws-mermaid --type rds my-database
  aws-mermaid i-0123456789abcdef0 rds:my-database lambda:my-function --profile prod

対応する入力:
  i- vpc- subnet- sg- vol- eni- nat- igw-  (EC2 系のリソース ID)
  ELB / ターゲットグループ / RDS (db, cluster) / Lambda / Auto Scaling の ARN
  名前で指定する場合は「種別:名前」(rds:my-db) または --type で種別を指定
  (種別: rds, aurora, lambda, asg, alb, clb, tg など)
"""

_FORMATS = ("mermaid", "markdown", "html", "json")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="aws-mermaid",
        description="AWS のリソース ID を起点に関連リソースを辿り、Mermaid 構成図を出力します。",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("resources", nargs="+", metavar="RESOURCE", help="リソース ID / ARN / 名前 (複数指定可)")
    p.add_argument("-t", "--type", choices=sorted(TYPE_ALIASES), metavar="TYPE",
                   help="名前で指定するときのリソース種別 (rds, lambda, asg, alb, tg など)")
    p.add_argument("--region", help="AWS リージョン (省略時は ARN またはプロファイルの設定)")
    p.add_argument("--profile", help="AWS プロファイル名")
    p.add_argument("-d", "--depth", type=int, default=1,
                   help="関連リソースを辿るホップ数 (既定: 1、0 は起点と配置先のみ)")
    p.add_argument("-o", "--output", help="出力ファイル (省略時は標準出力)")
    p.add_argument("-f", "--format", choices=_FORMATS,
                   help="出力形式 (省略時は -o の拡張子から判定: .md / .html / .json、それ以外は mermaid)")
    p.add_argument("--direction", choices=("LR", "TB", "RL", "BT"), default="LR", help="図の向き (既定: LR)")
    p.add_argument("--max-peers", type=int, default=15,
                   help="1 つのセキュリティグループから辿る相手の上限。超えたら 1 ノードに集約 (既定: 15)")
    p.add_argument("--no-az", action="store_true", help="サブネットを AZ でグループ化しない")
    p.add_argument("--no-volumes", action="store_true", help="EBS ボリュームを載せない")
    p.add_argument("--no-iam", action="store_true", help="IAM ロールを載せない")
    p.add_argument("--no-routes", action="store_true", help="ルートテーブルの経路 (IGW / NAT など) を載せない")
    p.add_argument("--no-sg-flows", action="store_true", help="セキュリティグループの許可を通信の矢印として描かない")
    p.add_argument("--no-cidr", action="store_true", help="CIDR / プレフィックスリストの通信元を載せない")
    p.add_argument("--no-target-scan", action="store_true",
                   help="EC2 / Lambda を起点にしたとき、ターゲットグループを走査して LB を探さない")
    p.add_argument("-v", "--verbose", action="store_true", help="API 呼び出しなどの詳細ログを出す")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _guess_format(output: Optional[str]) -> str:
    if output:
        lower = output.lower()
        if lower.endswith((".md", ".markdown")):
            return "markdown"
        if lower.endswith((".html", ".htm")):
            return "html"
        if lower.endswith(".json"):
            return "json"
    return "mermaid"


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.depth < 0:
        parser.error("--depth は 0 以上を指定してください")

    logging.basicConfig(format="%(levelname)s: %(message)s", stream=sys.stderr, level=logging.WARNING)
    if args.verbose:
        logging.getLogger("aws_mermaid").setLevel(logging.DEBUG)

    try:
        refs = [parse_ref(r, args.type) for r in args.resources]
    except RefError as err:
        parser.error(str(err))

    # boto3 は import が重いので引数検証の後に読み込む
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

    from .api import AwsApi, ResourceNotFound
    from .discover import Discoverer, Options
    from .render import render_mermaid, to_html, to_markdown

    region = args.region or next((r.region for r in refs if r.region), None)
    try:
        session = boto3.Session(profile_name=args.profile, region_name=region)
    except ProfileNotFound as err:
        print(f"エラー: {err}", file=sys.stderr)
        return 1
    if not session.region_name:
        print("エラー: リージョンが決まりません。--region を指定してください", file=sys.stderr)
        return 1

    options = Options(
        depth=args.depth,
        volumes=not args.no_volumes,
        iam=not args.no_iam,
        routes=not args.no_routes,
        sg_flows=not args.no_sg_flows,
        cidr_sources=not args.no_cidr,
        target_scan=not args.no_target_scan,
        max_peers=args.max_peers,
    )
    api = AwsApi(session)
    try:
        graph = Discoverer(api, options).discover(refs)
    except ResourceNotFound as err:
        print(f"エラー: リソースが見つかりません: {err} (リージョン {session.region_name})", file=sys.stderr)
        return 1
    except NoCredentialsError:
        print("エラー: AWS の認証情報が見つかりません (--profile や環境変数を確認してください)", file=sys.stderr)
        return 1
    except (ClientError, BotoCoreError) as err:
        print(f"エラー: {err}", file=sys.stderr)
        return 1

    fmt = args.format or _guess_format(args.output)
    title = f"{', '.join(args.resources)} の構成図"
    if fmt == "json":
        text = json.dumps(graph.to_dict(), ensure_ascii=False, indent=2) + "\n"
    else:
        mermaid = render_mermaid(graph, direction=args.direction, group_by_az=not args.no_az)
        text = {"mermaid": lambda: mermaid,
                "markdown": lambda: to_markdown(mermaid, title),
                "html": lambda: to_html(mermaid, title)}[fmt]()

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)

    resources = sum(1 for n in graph.nodes.values() if n.kind not in ("vpc", "subnet"))
    summary = f"{resources} リソース, {len(graph.edges)} 本の線"
    if args.output:
        summary += f" -> {args.output}"
    if api.warnings:
        summary += f" (警告 {len(api.warnings)} 件: 権限不足などで一部の情報を省略)"
    print(summary, file=sys.stderr)
    if len(graph.edges) > 500:
        print("注意: 線が 500 本を超えています。Mermaid の既定上限を超えるため --depth や --max-peers を"
              "下げるか、HTML 出力 (上限を引き上げ済み) を使ってください", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
