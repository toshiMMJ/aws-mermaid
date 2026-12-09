# aws-mermaid

AWS のリソース ID (EC2 インスタンス ID など) を 1 つ渡すと、関連するリソースを AWS API で辿り、
**Mermaid の構成図**を出力する CLI です。

```console
$ aws-mermaid i-0123456789abcdef0 -o web.md
14 リソース, 11 本の線 -> web.md
```

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 400}}}%%
flowchart LR
  internet(("<b>Internet</b>"))
  cidr_office>"<b>203.0.113.0/24</b><br/>CIDR<br/>office"]
  role["<b>web-role</b><br/>IAM Role"]
  subgraph region["AWS Cloud · ap-northeast-1"]
    subgraph vpc["VPC: main-vpc (vpc-0a1b) · 10.0.0.0/16"]
      igw(["<b>igw-0c1d</b><br/>Internet Gateway"])
      alb{{"<b>web-alb</b><br/>ALB<br/>internet-facing"}}
      tg[/"<b>web-tg</b><br/>Target Group<br/>HTTP:80 (instance)"/]
      subgraph az["AZ ap-northeast-1a"]
        subgraph priv["Private subnet: private-a · 10.0.10.0/24"]
          web["<b>web-1</b><br/>EC2 · i-0123456789abcdef0<br/>t3.micro · 10.0.10.4"]
          db[("<b>app-db</b><br/>RDS<br/>mysql 8.0<br/>db.t3.micro")]
        end
        subgraph pub["Public subnet: public-a · 10.0.0.0/24"]
          nat[["<b>nat-0e1f</b><br/>NAT Gateway"]]
        end
      end
    end
  end
  internet -->|"tcp/443"| alb
  alb ==>|"HTTP:80"| tg
  tg ==>|"HTTP:80"| web
  web -->|"tcp/3306"| db
  cidr_office -->|"tcp/22"| web
  web -.-|"instance profile"| role
  priv -.->|"0.0.0.0/0"| nat
  pub -.->|"0.0.0.0/0"| igw
  style web stroke-width:4px
```

## インストール

Python 3.9 以上が必要です。

```console
$ python3 -m venv .venv
$ .venv/bin/pip install -e .
$ .venv/bin/aws-mermaid --help
```

認証情報は AWS CLI と同じもの (`~/.aws/credentials`、環境変数、SSO など) を使います。

## 使い方

```console
# EC2 インスタンスを起点に (既定は 1 ホップ)
aws-mermaid i-0123456789abcdef0

# 2 ホップ先まで辿る (EC2 -> RDS -> その RDS に繋がる Lambda なども)
aws-mermaid i-0123456789abcdef0 --depth 2

# VPC 全体
aws-mermaid vpc-0abc1234 -o vpc.html

# ARN で指定 (リージョンも ARN から読み取る)
aws-mermaid arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:loadbalancer/app/web-alb/50dc6c495c0c9188

# 名前で指定するリソースは「種別:名前」または --type
aws-mermaid rds:app-db
aws-mermaid --type lambda worker

# 複数を起点にして 1 枚の図に
aws-mermaid i-0123456789abcdef0 rds:app-db lambda:worker --profile prod --region ap-northeast-1
```

### 出力形式

`-o` の拡張子で自動判定します。`-f` で明示もできます。

| 拡張子 / `-f` | 内容 |
|---|---|
| (標準出力) / `.mmd` / `mermaid` | Mermaid のソース |
| `.md` / `markdown` | ` ```mermaid ` ブロックと凡例。GitHub や GitLab でそのまま表示されます |
| `.html` / `html` | ブラウザで開くと描画されます (Mermaid を CDN から読み込みます) |
| `.json` / `json` | 探索結果のグラフ (ノードと辺)。ほかのツールとの連携用 |

### 起点に指定できるリソース

| 種類 | 指定方法 |
|---|---|
| EC2 インスタンス / VPC / サブネット / セキュリティグループ / EBS / ENI / NAT Gateway / IGW | `i-` `vpc-` `subnet-` `sg-` `vol-` `eni-` `nat-` `igw-` の ID |
| ALB / NLB / GWLB | ARN、または `alb:名前` |
| Classic Load Balancer | ARN、または `clb:名前` |
| ターゲットグループ | ARN、または `tg:名前` |
| RDS インスタンス | ARN、`rds:識別子`、または `db-` で始まるリソース ID |
| Aurora / RDS クラスター | ARN、または `aurora:クラスター識別子` (所属インスタンスを起点にします) |
| Lambda 関数 | ARN、または `lambda:関数名` |
| Auto Scaling グループ | ARN、または `asg:名前` |

ENI を指定した場合は、その ENI の持ち主 (EC2、RDS、Lambda など) を起点にします。

## 何を「関連」として辿るか

| 起点 | 辿るもの |
|---|---|
| EC2 | EBS、IAM ロール (インスタンスプロファイル)、Auto Scaling グループ、自分をターゲットにしている TG と LB、Classic LB、セキュリティグループで通信が許可されている相手 |
| ALB / NLB | リスナー → TG → ターゲット (EC2 / IP / Lambda / ALB)、SG で許可された相手 |
| RDS / Lambda / ElastiCache など | SG で許可された相手 (Lambda は実行ロールと、Lambda をターゲットにする TG も) |
| Auto Scaling | 所属インスタンス、TG と LB |
| VPC / サブネット | 中にあるすべてのリソース (EC2、ENI の持ち主、LB、RDS、Lambda など) |
| セキュリティグループ | その SG を使うリソースと、その SG と通信が許可されている相手 |
| NAT / IGW | そこへルーティングしているサブネット |

さらに、図に載ったすべてのリソースについて次を描きます。

- **配置**: Region > VPC > AZ > サブネット の入れ子。サブネットはルートテーブルに IGW 経路があれば Public、なければ Private と表示します
- **経路**: 各サブネットのルートテーブルの行き先 (IGW、NAT、Transit Gateway、VPC ピアリング、VPC エンドポイントなど)
- **通信**: セキュリティグループのインバウンドルールから「誰が誰にどのポートで繋げるか」。`0.0.0.0/0` は Internet、それ以外の CIDR やプレフィックスリスト (CloudFront など) も通信元として描きます

「相手」を見つけるのはセキュリティグループの参照関係です。例えば `db-sg` が `web-sg` から 3306 を許可していれば、`web-sg` を使うリソースと `db-sg` を使うリソースが繋がります。
SG を使っているリソースは ENI から網羅的に探すので、ECS タスク、VPC エンドポイント、EFS なども見つかります。

## 図の読み方

| 線 | 意味 |
|---|---|
| `A --> B` 実線 | セキュリティグループで A から B への通信が許可されている (ラベルはポート) |
| `A ==> B` 太線 | ロードバランサー → ターゲットグループ → ターゲットの転送 |
| `A -.-> B` 点線矢印 | サブネットのルートテーブルの経路 (ラベルは宛先 CIDR) |
| `A -.- B` 点線 | アタッチ・所属 (EBS、IAM ロール、Auto Scaling など) |

太枠のノードが起点です。色は種類を表します (橙: コンピュート、紫: ネットワーク、青: データベース、緑: ストレージ、赤: IAM / SG、灰: AWS の外)。

## オプション

| オプション | 説明 |
|---|---|
| `-d, --depth N` | 関連リソースを辿るホップ数 (既定 1)。0 は起点と配置先だけ |
| `-t, --type TYPE` | 名前で指定するリソースの種別 (ID のプレフィックスより優先) |
| `--region` / `--profile` | AWS のリージョン / プロファイル |
| `-o FILE` / `-f FORMAT` | 出力先と形式 |
| `--direction LR\|TB\|RL\|BT` | 図の向き (既定 LR) |
| `--max-peers N` | 1 つの SG から辿る相手の上限 (既定 15)。超えると「SG members: N resources」の 1 ノードにまとめます |
| `--no-az` | サブネットを AZ でまとめない |
| `--no-volumes` / `--no-iam` | EBS / IAM ロールを載せない |
| `--no-routes` | 経路 (IGW / NAT など) を載せない |
| `--no-sg-flows` | セキュリティグループの許可を矢印にしない |
| `--no-cidr` | CIDR / プレフィックスリストを通信元として載せない |
| `--no-target-scan` | EC2 / Lambda 起点のとき、全ターゲットグループを走査して LB を探すのを省略 (TG が多い環境で速くなります) |
| `-v, --verbose` | 呼び出した API などの詳細ログ |

## 必要な IAM 権限

読み取り専用の権限だけを使います。AWS 管理ポリシー `ReadOnlyAccess` で足ります。個別に付ける場合は以下です。

```
ec2:DescribeInstances, ec2:DescribeSubnets, ec2:DescribeVpcs, ec2:DescribeSecurityGroups,
ec2:DescribeNetworkInterfaces, ec2:DescribeNatGateways, ec2:DescribeInternetGateways,
ec2:DescribeVolumes, ec2:DescribeRouteTables, ec2:DescribeVpcEndpoints, ec2:DescribeManagedPrefixLists,
elasticloadbalancing:DescribeLoadBalancers, elasticloadbalancing:DescribeTargetGroups,
elasticloadbalancing:DescribeTargetHealth, elasticloadbalancing:DescribeListeners,
elasticloadbalancing:DescribeRules,
rds:DescribeDBInstances, rds:DescribeDBClusters,
lambda:ListFunctions, lambda:GetFunction,
autoscaling:DescribeAutoScalingInstances, autoscaling:DescribeAutoScalingGroups,
iam:GetInstanceProfile, elasticache:DescribeCacheClusters
```

一部の権限がない場合は、その部分だけを省いて図を出し、警告を標準エラーに表示します。

## 制約

- 1 回の実行で扱うのは 1 リージョンです
- 通信の矢印は SG の**インバウンド**ルールだけから描きます。アウトバウンドルールとネットワーク ACL は考慮しません
- 同じ SG 同士の自己参照ルールは省略します
- 別アカウントの SG を参照しているルールは「SG (参照不可)」ノードになります
- RDS のサブネットは、DB サブネットグループのうち DB と同じ AZ のものと推定します
- Route 53、CloudFront、API Gateway、S3 (ゲートウェイエンドポイント以外) などの VPC 外サービスは辿りません
- 持ち主を特定できない ENI は「ENI」ノードとして説明文付きで描きます
- Mermaid の既定の上限は 500 本の線です。超える場合は `--depth` や `--max-peers` を下げるか、上限を引き上げてある HTML 出力を使ってください

## 開発

```console
$ .venv/bin/pip install -e '.[test]'
$ .venv/bin/pytest
```

テストは [moto](https://github.com/getmoto/moto) で AWS をモックして動くので、AWS アカウントは不要です。
`mmdc` ([mermaid-cli](https://github.com/mermaid-js/mermaid-cli)) が PATH にあるか、環境変数 `MMDC` で場所を指定すると、生成した図が実際の Mermaid で描画できるかも検証します (`MMDC_PUPPETEER_CONFIG` で Chrome の場所などを渡せます)。

```
src/aws_mermaid/
  cli.py       コマンドライン
  refs.py      入力 (ID / ARN / 種別:名前) の解析
  api.py       boto3 のラッパー (キャッシュ、ページング、権限エラーの警告化)
  eni.py       ENI の持ち主の判定
  discover.py  関連リソースの探索とグラフ作成
  model.py     グラフのデータ構造
  render.py    Mermaid / Markdown / HTML への変換
```
