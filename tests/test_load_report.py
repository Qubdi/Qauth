# SPDX-License-Identifier: Apache-2.0
"""The load test's HTML report (scripts/load/report.py): reads summary.csv, writes one self-contained page."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("report", ROOT / "scripts" / "load" / "report.py")
report = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
spec.loader.exec_module(report)  # type: ignore[union-attr]

HEADER = "users,cpus,mem,redis,copies,result,req_per_s,me_p95_ms,login_p95_ms,error_pct,dropped,oom\n"
ROWS = (
    "600,0.5,512m,0,1,pass,8.5,94.2,1065.2,0,0,oom=false \n"
    "1200,0.5,512m,0,1,FAIL,14.6,550.4,1563.4,0,5,oom=false \n"
    "600,0.5,512m,1,2,pass,9.6,43.3,197.8,0,0,oom=false \n"
    "2400,0.5,512m,1,2,pass,30.7,246.9,901.3,0,0,oom=false \n"
    "4800,0.5,512m,1,2,FAIL,52.7,4862.4,6290.7,13.78,331,oom=true \n"
    "1200,0.5,512m,1,4,start-failed,,,,,,\n"
)


def make(tmp_path: Path, rows: str = ROWS, meta: str | None = None) -> Path:
    (tmp_path / "summary.csv").write_text(HEADER + rows)
    if meta:
        (tmp_path / "meta.json").write_text(meta)
    out = tmp_path / "report.html"
    assert report.main(["report.py", str(tmp_path), str(out)]) == 0
    return out


def test_the_report_says_what_held_and_lists_every_run(tmp_path: Path) -> None:
    page = make(tmp_path, meta='{"think": 30, "duration": "30s", "login_pct": 2, "accounts": "1000", "date": "2026-11-25 10:00", "commit": "abc1234"}').read_text()
    assert page.startswith("<!doctype html>") and "<title>QAuth load test</title>" in page
    assert "1 copy, Postgres only" in page and "2 copies, with Redis" in page and "4 copies, with Redis" in page
    assert "80 req/s" in page  # 2400 people at 30 s is the highest 2-copy level that passed
    assert "20 req/s" in page  # and 600 for the single copy
    assert "none passed" in page  # the 4-copy setup never started
    assert "start-failed" in page and "out of memory" in page and "13.78 % errors" in page and "331 dropped" in page
    assert "abc1234" in page and "30s" in page and "98 % token checks" in page
    assert "<svg" in page and "limit 500 ms" in page and "limit 1.5 s" in page


def test_the_report_is_one_file_with_no_scripts_or_network(tmp_path: Path) -> None:
    page = make(tmp_path).read_text()
    assert "<script" not in page and "http://" not in page.replace("http://www.w3.org", "") and "https://" not in page
    assert "prefers-color-scheme:dark" in page and "min-width:680px" in page


def test_a_missing_or_empty_result_is_an_error_not_an_empty_page(tmp_path: Path) -> None:
    assert report.main(["report.py", str(tmp_path), str(tmp_path / "r.html")]) == 1
    (tmp_path / "summary.csv").write_text(HEADER)
    assert report.main(["report.py", str(tmp_path), str(tmp_path / "r.html")]) == 1
    assert not (tmp_path / "r.html").exists()


def test_the_think_time_sets_the_offered_load(tmp_path: Path) -> None:
    (tmp_path / "summary.csv").write_text(HEADER + "600,0.5,512m,1,1,pass,1,10,10,0,0,oom=false\n")
    runs = report.read_runs(tmp_path, 10.0)
    assert runs[0]["offered"] == 60.0 and report.label(runs[0]) == "1 copy, with Redis"
    assert report.ms(1500.0) == "1.5 s" and report.ms(94.2) == "94 ms" and report.ms(None) == "–"
