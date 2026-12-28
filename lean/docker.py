"""Everything that talks to Docker and Trivy goes through this file."""

import json
import re
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).parent
LABEL = "lean-machine"
# The app gets no administrator rights, no way to gain them, and a disk it cannot change
STRICT = ["--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
IMAGE_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:/@-]*")


class Problem(Exception):
    """Something the user can act on. The message is shown without a traceback."""


def docker(*args, stdin=None, stdout=subprocess.PIPE, timeout=600, check=True):
    try:
        result = subprocess.run(["docker", *args], input=stdin, stdout=stdout, stderr=subprocess.PIPE, timeout=timeout)
    except FileNotFoundError:
        raise Problem("Docker was not found. Install Docker and start it.") from None
    except subprocess.TimeoutExpired:
        raise Problem(f"Docker took longer than {timeout} seconds for: docker {args[0]}") from None
    if check and result.returncode:
        raise Problem(result.stderr.decode("utf-8", "replace").strip() or f"docker {args[0]} failed")
    return result


def inspect(image):
    if not IMAGE_NAME.fullmatch(image):
        raise Problem(f"{image} is not a valid image name.")
    result = docker("image", "inspect", image, check=False)
    if result.returncode:
        error = result.stderr.decode("utf-8", "replace").strip()
        if "no such image" in error.lower():
            raise Problem(f"The image {image} is not on this computer. Build it or pull it first.")
        raise Problem(error)
    return json.loads(result.stdout)[0]


def run_script(image, script, *args, network="none", stdout=subprocess.PIPE, timeout=600):
    """Runs one of the scripts in this folder with the Python of an image."""
    return docker(
        "run", "--rm", "-i", "--label", LABEL, "--network", network, "--user", "0", "--entrypoint", "python3", image,
        "-I", "-", *args, stdin=(HERE / script).read_bytes(), stdout=stdout, timeout=timeout, check=False,
    )


def measure(image):
    result = run_script(image, "measure.py")
    if result.returncode:
        raise Problem(f"{image} could not be measured: {result.stderr.decode('utf-8', 'replace').strip()[-500:]}")
    return json.loads(result.stdout)


def collect(image, options, tar_path):
    with open(tar_path, "wb") as tar:
        result = run_script(image, "collect.py", json.dumps(options), stdout=tar)
    errors = result.stderr.decode("utf-8", "replace").strip()
    if result.returncode:
        if "NOT_DEBIAN" in errors:
            raise Problem("Only images based on Debian or Ubuntu work, such as python:3.13-slim. This one is not.")
        if "python3" in errors and "not found" in errors:
            raise Problem("There is no python3 in this image. Lean Machine only works for Python apps.")
        raise Problem(f"The files could not be collected: {errors[-500:]}")
    return json.loads(errors.rsplit("NOTES ", 1)[1])


def quote(value):
    """Docker reads these like a Dockerfile, where $NAME would be replaced."""
    if "\n" in value or "\r" in value:
        raise Problem("A setting of the image contains a line break, which is not supported.")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$") + '"'


def image_settings(config, user):
    """The settings of the original image, as instructions for the new one."""
    changes = [f"ENV {name}={quote(value)}" for name, _, value in (item.partition("=") for item in config.get("Env") or [])]
    changes += [f"LABEL {quote(name)}={quote(value)}" for name, value in (config.get("Labels") or {}).items()]
    changes += [f"EXPOSE {port}" for port in config.get("ExposedPorts") or {}]
    changes += [f"VOLUME {json.dumps([path])}" for path in config.get("Volumes") or {}]
    if config.get("WorkingDir"):
        changes.append("WORKDIR " + config["WorkingDir"].replace("\\", "\\\\").replace("$", "\\$"))
    if config.get("StopSignal"):
        changes.append(f"STOPSIGNAL {config['StopSignal']}")
    if config.get("Entrypoint"):
        changes.append(f"ENTRYPOINT {json.dumps(config['Entrypoint'])}")
    if config.get("Cmd"):
        changes.append(f"CMD {json.dumps(config['Cmd'])}")
    changes.append(f"USER {user}")
    return changes


def import_image(tar_path, changes, name):
    options = [part for change in changes for part in ("--change", change)]
    docker("import", *options, str(tar_path), name)


def scan(image, folder):
    """Returns the known vulnerabilities, or None if they could not be checked."""
    if not shutil.which("trivy"):
        return None
    saved, report = Path(folder) / "image.tar", Path(folder) / "trivy.json"
    docker("save", "-o", str(saved), image)
    try:
        result = subprocess.run(
            ["trivy", "image", "--quiet", "--scanners", "vuln", "--format", "json", "--output", str(report), "--input", str(saved)],
            capture_output=True, timeout=1200,
        )
        if result.returncode:
            raise Problem("Trivy failed: " + result.stderr.decode("utf-8", "replace").strip()[-500:])
        return read_trivy(json.loads(report.read_text("utf-8")))
    except subprocess.TimeoutExpired:
        raise Problem("Trivy took longer than 20 minutes.") from None
    finally:
        saved.unlink(missing_ok=True)


def read_trivy(data):
    if not (data.get("Metadata") or {}).get("OS") or not data.get("Results"):
        raise Problem("Trivy did not recognise the contents of the image, so its result cannot be trusted.")
    found = {}
    for result in data["Results"]:
        for item in result.get("Vulnerabilities") or []:
            found[item["VulnerabilityID"], item["PkgName"]] = {
                "id": item["VulnerabilityID"], "package": item["PkgName"], "severity": item.get("Severity", "UNKNOWN"),
                "installed": item.get("InstalledVersion", ""), "fixed": item.get("FixedVersion", ""),
            }
    return list(found.values())
