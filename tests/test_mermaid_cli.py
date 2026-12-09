"""生成した図が実際の Mermaid で描画できるかを mermaid-cli (mmdc) で確認する。

mmdc がない環境ではスキップする。
  MMDC=/path/to/mmdc                    mmdc の場所 (PATH 上にあれば不要)
  MMDC_PUPPETEER_CONFIG=puppeteer.json  Chrome の場所などを渡す場合
"""

import os
import shutil
import subprocess

import pytest

from aws_mermaid.cli import main

MMDC = os.environ.get("MMDC") or shutil.which("mmdc")
pytestmark = pytest.mark.skipif(not MMDC, reason="mermaid-cli (mmdc) が見つからない")


@pytest.mark.parametrize("root,extra", [
    ("web", []), ("web", ["--depth", "2"]), ("vpc", []), ("sg_db", []), ("alb", ["--no-az", "--direction", "TB"]),
])
def test_mmdc_renders(session, env, tmp_path, root, extra):
    source = tmp_path / "diagram.mmd"
    assert main([env[root], "-o", str(source), *extra]) == 0
    cmd = [MMDC, "-q", "-i", str(source), "-o", str(tmp_path / "diagram.svg")]
    if os.environ.get("MMDC_PUPPETEER_CONFIG"):
        cmd += ["-p", os.environ["MMDC_PUPPETEER_CONFIG"]]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stderr
    assert "<svg" in (tmp_path / "diagram.svg").read_text(encoding="utf-8")
