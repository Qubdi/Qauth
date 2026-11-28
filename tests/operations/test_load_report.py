# SPDX-License-Identifier: Apache-2.0
"""The load test's HTML report (scripts/load/report.py): reads summary.csv, writes one self-contained page."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("report", ROOT / "scripts" / "load" / "report.py")
report = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
spec.loader.exec_module(report)  # type: ignore[union-attr]

HEADER = (
    "users,cpus,mem,redis,copies,result,req_per_s,me_p95_ms,login_p95_ms,error_pct,dropped,oom\n"
)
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
    page = make(
        tmp_path,
        meta='{"think": 30, "duration": "30s", "login_pct": 2, "accounts": "1000", "date": "2026-11-25 10:00", "commit": "abc1234"}',
    ).read_text()
    assert page.startswith("<!doctype html>") and "<title>QAuth load test</title>" in page
    assert (
        "1 copy, Postgres only" in page
        and "2 copies, with Redis" in page
        and "4 copies, with Redis" in page
    )
    assert "80 req/s" in page  # 2400 people at 30 s is the highest 2-copy level that passed
    assert "20 req/s" in page  # and 600 for the single copy
    assert "none passed" in page  # the 4-copy setup never started
    assert (
        "start-failed" in page
        and "out of memory" in page
        and "13.78 % errors" in page
        and "331 dropped" in page
    )
    assert "abc1234" in page and "30s" in page and "98 % token checks" in page
    assert "<svg" in page and "limit 500 ms" in page and "limit 1.5 s" in page


def test_the_report_is_one_file_with_no_scripts_or_network(tmp_path: Path) -> None:
    page = make(tmp_path).read_text()
    assert (
        "<script" not in page
        and "http://" not in page.replace("http://www.w3.org", "")
        and "https://" not in page
    )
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


OPS_HEADER = "op,copies,cpus,mem,redis,vus,rps,p50_ms,p95_ms,p99_ms,error_pct,seconds,oom\n"
OPS_ROWS = (
    "me,1,1,2g,0,48,257.9,167.3,434.3,622.1,0,17.1,0\n"
    "me,1,1,2g,1,48,241.6,176.7,334.4,529.8,0,17.1,0\n"
    "login,1,1,2g,0,16,6.6,2617,3126.1,3382.9,0,18.4,0\n"
    "login,1,1,2g,1,16,6.6,2695.6,3672.2,4235.8,2.5,17.5,1\n"
    "logout,1,1,2g,0,48,0,,,,100,7,0\n"
)


def test_the_capacity_of_each_kind_of_request_is_a_table_and_a_chart(tmp_path: Path) -> None:
    (tmp_path / "ops.csv").write_text(OPS_HEADER + OPS_ROWS)  # no summary.csv: a capacity-only page
    out = tmp_path / "report.html"
    assert report.main(["report.py", str(tmp_path), str(out)]) == 0
    page = out.read_text()
    assert "How many requests it takes" in page and "Under a steady load" not in page
    assert "Who am I (session check)" in page and "Sign in with a password" in page
    assert "258" in page and "6.6" in page  # requests per second, rounded for reading
    assert "1 copy, 1 CPU each, Postgres only" in page and "1 copy, 1 CPU each, with Redis" in page
    assert "2.5 % errors" in page and "out of memory" in page  # what went wrong is on the row
    assert "<svg" in page and "requests per second (logarithmic)" in page and "<script" not in page
    runs = report.read_ops(tmp_path)
    assert [r["op"] for r in runs] == ["me", "me", "login", "login", "logout"] and runs[3][
        "oom"
    ] is True


def test_both_kinds_of_result_can_share_a_page(tmp_path: Path) -> None:
    out = make(tmp_path)
    (tmp_path / "ops.csv").write_text(OPS_HEADER + OPS_ROWS)
    assert report.main(["report.py", str(tmp_path), str(out)]) == 0
    page = out.read_text()
    assert "How many requests it takes" in page and "Under a steady load" in page
