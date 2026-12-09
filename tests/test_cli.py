import json

import pytest

from aws_mermaid.cli import main


def test_stdout_mermaid(session, env, capsys):
    assert main([env["web"], "--region", "ap-northeast-1"]) == 0
    out, err = capsys.readouterr()
    assert "flowchart LR" in out
    assert "web-1" in out
    assert "リソース" in err


@pytest.mark.parametrize("name,marker", [
    ("diagram.md", "```mermaid"),
    ("diagram.html", "mermaid.render"),
    ("diagram.mmd", "flowchart LR"),
])
def test_format_from_extension(session, env, tmp_path, name, marker):
    path = tmp_path / name
    assert main([env["web"], "-o", str(path)]) == 0
    assert marker in path.read_text(encoding="utf-8")


def test_json_output(session, env, tmp_path):
    path = tmp_path / "graph.json"
    assert main([env["vpc"], "-o", str(path)]) == 0
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["roots"] == [env["vpc"]]
    assert {n["kind"] for n in data["nodes"]} >= {"ec2", "lb", "rds", "lambda", "nat", "igw"}


def test_multiple_roots_and_options(session, env, capsys):
    assert main([env["web"], "rds:app-db", "--direction", "TB", "--no-az", "--depth", "0"]) == 0
    out, _ = capsys.readouterr()
    assert "flowchart TB" in out and "app-db" in out and "az_" not in out


def test_not_found_exit_code(session, env, capsys):
    assert main(["i-0123456789abcdef0"]) == 1
    assert "見つかりません" in capsys.readouterr().err


def test_unknown_id_is_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["my-database"])
    assert exc.value.code == 2
    assert "--type" in capsys.readouterr().err
