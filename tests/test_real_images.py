"""Builds small images and makes them lean. Needs Docker.

BASE_IMAGE is the image they are built on (default python:3.13-slim).
"""

import json
import os
import subprocess

import pytest

from lean.__main__ import main

BASE = os.environ.get("BASE_IMAGE", "python:3.13-slim")
pytestmark = pytest.mark.skipif(not os.environ.get("REAL_IMAGES"), reason="set REAL_IMAGES=1 to run these")
SERVER = "import http.server; http.server.test(http.server.SimpleHTTPRequestHandler, port=8080)"


def sh(*command):
    return subprocess.run(command, capture_output=True, text=True)


def exists(image):
    return sh("docker", "image", "inspect", image).returncode == 0


@pytest.fixture
def build(tmp_path):
    names = []

    def make(name, *lines):
        name = f"lean-test-{name}"
        names.extend([name, f"{name}:lean"])
        done = subprocess.run(["docker", "build", "-q", "-t", name, "-"], input="\n".join([f"FROM {BASE}", *lines]), capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        return name

    yield make
    assert not sh("docker", "ps", "-aq", "--filter", "label=lean-machine").stdout, "a container was left behind"
    assert "lean-machine-trial" not in sh("docker", "images").stdout, "a trial image was left behind"
    sh("docker", "rmi", "-f", *names)


def lean(tmp_path, *arguments):
    head, dashes, tail = " ".join(arguments).partition(" -- ")
    return main([*head.split(), "--no-scan", "--report", str(tmp_path), *(["--", *tail.split()] if dashes else [])])


def test_web_app(build, tmp_path, capsys):
    image = build("web", "WORKDIR /site", "RUN echo hello > page.txt", f"CMD {json.dumps(['python3', '-c', SERVER])}")
    assert lean(tmp_path, image, "--port 8080 --check /page.txt --check /missing") == 0
    text = capsys.readouterr().out
    assert "also with strict settings" in text and "--read-only" in text
    for program in ("sh", "bash", "apt", "dpkg", "pip"):
        assert sh("docker", "run", "--rm", "--entrypoint", program, f"{image}:lean").returncode == 127
    user = sh("docker", "run", "--rm", "--entrypoint", "python3", f"{image}:lean", "-c", "import os; print(os.getuid())")
    assert user.stdout.strip() == "65534"


def test_standard_library_still_works(build, tmp_path):
    """Both images must print the same, including the number of trusted certificates."""
    code = """
import bz2, ctypes, lzma, os, socket, sqlite3, ssl, sys, zlib, zoneinfo
print(len(ssl.create_default_context().get_ca_certs()), socket.gethostbyname("localhost"))
print(sqlite3.connect(":memory:").execute("select 1").fetchone(), os.environ["PRICE"], sys.argv[1:])
"""
    image = build("stdlib", r'ENV PRICE="\$5 \"x\""', f"ENTRYPOINT {json.dumps(['/usr/bin/env', 'python3', '-c', code])}", 'CMD ["wrong"]')
    assert lean(tmp_path, image, "-- one two") == 0
    assert "$5 \"x\" ['one', 'two']" in sh("docker", "run", "--rm", f"{image}:lean", "one", "two").stdout


def test_scanners_can_still_see_the_packages(build, tmp_path):
    image = build("records", 'CMD ["python3", "-c", "print(1)"]')
    assert lean(tmp_path, image) == 0
    code = "print(open('/var/lib/dpkg/status').read()); print(open('/etc/os-release').read())"
    text = sh("docker", "run", "--rm", "--entrypoint", "python3", f"{image}:lean", "-c", code).stdout
    assert "Package: libc6\n" in text and "Status: install ok installed" in text and "\nID=" in text
    assert "Package: bash\n" not in text


def test_a_broken_app_is_not_saved(build, tmp_path, capsys):
    """The program is started by the app, so nothing shows that it is needed."""
    image = build("hidden", """CMD ["python3", "-c", "import subprocess; subprocess.run(['/usr/bin/sort', '--version'], check=True)"]""")
    assert lean(tmp_path, image) == 1
    assert not exists(f"{image}:lean")
    assert "No such file" in capsys.readouterr().out
    assert lean(tmp_path, image, "--keep /usr/bin/sort") == 0
    assert exists(f"{image}:lean")


def test_app_that_writes_and_uses_a_shell(build, tmp_path, capsys):
    image = build("writes", "RUN mkdir /data && chown 65534 /data", "WORKDIR /data", "CMD python3 -c 'open(\"x\", \"w\").write(\"1\"); print(2)'")
    assert lean(tmp_path, image) == 0
    text = capsys.readouterr().out
    assert "not with the strict settings" in text and "--read-only" not in text


@pytest.mark.parametrize(("name", "lines", "arguments", "message"), [
    ("crash", ['CMD ["python3", "-c", "raise SystemExit(3)"]'], "", "error 3"),
    ("port", ["EXPOSE 8080", 'CMD ["python3", "-c", "print(1)"]'], "", "Add --port 8080"),
    ("keep", ['CMD ["python3", "-c", "print(1)"]'], "--keep /nope", "/nope is not in the image"),
])
def test_problems_are_explained(build, tmp_path, capsys, name, lines, arguments, message):
    image = build(name, *lines)
    assert lean(tmp_path, image, arguments) == 2
    assert message in capsys.readouterr().err
    assert not exists(f"{image}:lean")


def test_image_that_does_not_exist(tmp_path, capsys):
    assert lean(tmp_path, "lean-test-nothing") == 2
    assert "not on this computer" in capsys.readouterr().err
