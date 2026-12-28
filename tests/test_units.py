import json
import re
import subprocess
import sys
from datetime import datetime

import pytest

from lean import docker
from lean.__main__ import lean_name, plan_settings, read_arguments
from lean.check import Check, compare_answers
from lean.collect import Collection, inside, read_ldd
from lean.docker import Problem, image_settings, quote, read_trivy
from lean.report import page, run_command, summary


@pytest.mark.parametrize(("image", "name"), [
    ("app", "app:lean"), ("app:latest", "app:lean"), ("localhost:5000/team/app:1.2", "localhost:5000/team/app:lean"),
    ("localhost:5000/app", "localhost:5000/app:lean"), ("app@sha256:abc", "app:lean"),
])
def test_lean_name(image, name):
    assert lean_name(image) == name


@pytest.mark.parametrize(("user", "root", "new"), [
    ("", True, "65534:65534"), ("root", True, "65534:65534"), ("0:0", True, "65534:65534"), ("root:app", True, "65534:65534"),
    ("app", False, "app"), ("1000:1000", False, "1000:1000"), ("rooty", False, "rooty"),
])
def test_root_is_replaced(user, root, new):
    _, planned, was_root, _ = plan_settings({"User": user})
    assert (planned, was_root) == (new, root)


def test_secret_names_are_reported_without_their_value():
    notes = " ".join(plan_settings({"Env": ["API_TOKEN=hunter2", "PATH=/bin"]})[3])
    assert "API_TOKEN" in notes and "hunter2" not in notes and "PATH" not in notes


@pytest.mark.parametrize("arguments", [
    ["app", "--check", "/x"], ["app", "--port", "80", "--check", "x"], ["app", "--keep", "relative"],
    ["app", "--output", "app"], ["app", "--output", "-bad"], ["app", "--port", "80", "--", "x"], [],
])
def test_wrong_arguments_are_refused(arguments):
    with pytest.raises(SystemExit):
        read_arguments(arguments)


@pytest.mark.parametrize("image", ["--privileged", "a b", "", "$(id)"])
def test_an_image_name_cannot_be_an_option(image):
    with pytest.raises(Problem):
        docker.inspect(image)


def test_settings_are_copied_and_not_expanded():
    config = {
        "Env": ['A=say "hi" $HOME \\', "B=x=y"], "Cmd": ["python", "a b.py"], "Entrypoint": None, "WorkingDir": "/srv",
        "ExposedPorts": {"80/tcp": {}}, "Labels": {"k": "v"}, "Volumes": {"/data": {}},
    }
    changes = image_settings(config, "app")
    assert 'ENV A="say \\"hi\\" \\$HOME \\\\"' in changes and 'ENV B="x=y"' in changes
    assert 'CMD ["python", "a b.py"]' in changes and 'VOLUME ["/data"]' in changes
    assert changes[-1] == "USER app"
    assert not any(c.startswith("ENTRYPOINT") for c in changes)


def test_a_line_break_cannot_add_an_instruction():
    with pytest.raises(Problem):
        quote("x\nUSER root")


def test_ldd_output():
    text = """/a.so:
\tlinux-vdso.so.1 (0x00007ff)
\tlibz.so.1 => /lib/x86_64-linux-gnu/libz.so.1 (0x00007f)
\tlibgone.so.2 => not found
\t/lib64/ld-linux-x86-64.so.2 (0x00007f)
/b.so:
\tnot a dynamic executable
"""
    assert read_ldd(text) == ({"/lib/x86_64-linux-gnu/libz.so.1", "/lib64/ld-linux-x86-64.so.2"}, {"libgone.so.2"})


def test_links_are_followed_step_by_step(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "real/lib.so.1.2").write_text("x")
    (tmp_path / "real/lib.so.1").symlink_to("lib.so.1.2")
    (tmp_path / "lib").symlink_to("real")
    (tmp_path / "loop").symlink_to("loop")
    keep = Collection()
    keep.add(f"{tmp_path}/lib/lib.so.1")
    keep.add(f"{tmp_path}/loop")
    keep.add(f"{tmp_path}/missing")
    names = {p.removeprefix(str(tmp_path)) for p in keep.paths if p.startswith(f"{tmp_path}/")}
    assert names == {"/lib", "/real", "/real/lib.so.1", "/real/lib.so.1.2", "/loop"}


def test_inside():
    assert inside("/proc", ("/proc",)) and inside("/proc/1", ("/proc",)) and not inside("/process", ("/proc",))


def test_scripts_only_need_the_standard_library():
    for name in ("collect", "measure", "probe"):
        source = (docker.HERE / f"{name}.py").read_text()
        modules = set(re.findall(r"^(?:import|from) (\w+)", source, re.MULTILINE))
        assert modules <= set(sys.stdlib_module_names)


def answer(status=200, kind="text/html", body="a"):
    return {"status": status, "type": kind, "body": body}


def test_compare_answers():
    before = {"/": answer(), "/new": answer(), "/x": answer(), "/gone": answer()}
    after = {"/": answer(), "/new": answer(body="b"), "/x": answer(status=500)}
    lines = {line[0]: line[2:] for line in compare_answers(before, after)}
    assert lines == {
        "GET /": ("200, same content", True), "GET /new": ("200, content differs", True),
        "GET /x": ("500", False), "GET /gone": ("no answer", False),
    }
    assert not any(line[3] for line in compare_answers(before, None))


def vulnerability(number, severity="HIGH", fixed=""):
    return {"VulnerabilityID": number, "PkgName": "p", "Severity": severity, "InstalledVersion": "1", "FixedVersion": fixed}


def test_trivy_counts_the_same_problem_once():
    data = {"Metadata": {"OS": {"Family": "debian"}}, "Results": [{"Vulnerabilities": [vulnerability("CVE-1")]}, {"Vulnerabilities": [vulnerability("CVE-1")]}, {}]}
    assert len(read_trivy(data)) == 1


@pytest.mark.parametrize("data", [{}, {"Results": [{}]}, {"Metadata": {"OS": {"Family": "debian"}}}])
def test_an_image_trivy_does_not_understand_is_not_called_clean(data):
    with pytest.raises(Problem):
        read_trivy(data)


FACTS = {
    "size": 200_000_000, "files": 5000, "setuid": ["/bin/su"], "programs": 300, "shells": ["sh"], "installers": ["apt"],
    "downloaders": [], "os_packages": 90, "python_packages": 5, "python": "3.13", "broken_modules": [],
}


def result(works=True, strict=True, scans=(None, None), notes=()):
    after = FACTS | {"size": 50_000_000, "files": 900, "setuid": [], "programs": 3, "shells": [], "installers": [], "os_packages": 8}
    return {
        "image": "app<script>", "output": "app:lean", "port": 80, "before": FACTS, "after": after, "was_root": True, "user": "1",
        "check": Check(works, strict, [("GET /<b>", "200", "200", works)], "<i>log</i>"), "notes": list(notes), "scans": scans, "packages": ["libc6"],
    }


def test_the_page_escapes_everything():
    html = page(result(works=False, notes=["<u>note"]), datetime(2026, 1, 2))
    assert "2 January 2026" in html
    for text in ("app<script>", "GET /<b>", "<i>log", "<u>note"):
        assert text not in html


def test_the_page_never_claims_zero_without_a_scan():
    html = page(result())
    assert "not checked in this run" in html
    assert "<th scope='row'>Known vulnerabilities</th>" not in html
    assert "were not checked" in summary(result())


def test_the_page_lists_what_an_update_fixes():
    new = [{"id": "CVE-2", "package": "libx", "severity": "LOW", "installed": "1", "fixed": "2"}, {"id": "CVE-3", "package": "liby", "severity": "LOW", "installed": "1", "fixed": ""}]
    html = page(result(scans=(new * 2, new)))
    assert "1 left that an update fixes" in html and "CVE-2" in html and "CVE-3" not in html


def test_a_broken_app_gets_no_start_command():
    assert "docker run" not in page(result(works=False)) + summary(result(works=False))
    assert "--read-only" not in run_command(result(strict=False))
    assert "--read-only" in run_command(result())


def test_docker_that_is_missing(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing)
    with pytest.raises(Problem, match="Install Docker"):
        docker.docker("ps")


def test_scan_without_trivy_is_unknown(monkeypatch):
    monkeypatch.setattr(docker.shutil, "which", lambda name: None)
    assert docker.scan("app", "/tmp") is None


def test_inspect_reads_the_first_image(monkeypatch):
    done = subprocess.CompletedProcess([], 0, json.dumps([{"Id": 1}]).encode(), b"")
    monkeypatch.setattr(docker, "docker", lambda *a, **k: done)
    assert docker.inspect("app") == {"Id": 1}
