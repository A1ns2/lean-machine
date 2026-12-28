"""Does the lean image still do the same as the original?"""

import json
import uuid
from dataclasses import dataclass, field

from lean.docker import LABEL, STRICT, Problem, docker, run_script

START_SECONDS = 60
COMMAND_SECONDS = 300


@dataclass
class Check:
    works: bool
    strict: bool  # it also works with the strict settings
    lines: list[tuple[str, str, str, bool]] = field(default_factory=list)  # what, original, lean, same
    log: str = ""


def run_web_app(image, helper, port, paths, env, strict):
    """Starts the app without internet access and returns its answers and its log."""
    options = [part for item in env for part in ("--env", item)]
    if strict:
        options += STRICT
    container = docker("run", "-d", "--label", LABEL, "--network", "none", *options, image).stdout.decode().strip()
    try:
        request = json.dumps({"port": port, "paths": paths, "seconds": START_SECONDS})
        result = run_script(helper, "probe.py", request, network=f"container:{container}")
        answers = json.loads(result.stdout) if result.returncode == 0 and result.stdout.strip() else None
        log = docker("logs", "--tail", "15", container, check=False)
        return answers, (log.stdout + log.stderr).decode("utf-8", "replace").strip()
    finally:
        docker("rm", "-f", "-v", container, check=False)


def compare_answers(before, after):
    lines = []
    for path, old in before.items():
        new = (after or {}).get(path) or {"status": 0, "type": "", "body": ""}
        same = (old["status"], old["type"]) == (new["status"], new["type"])
        note = "" if not same else ", same content" if old["body"] == new["body"] else ", content differs"
        lines.append((f"GET {path}", str(old["status"]), (str(new["status"]) if new["status"] else "no answer") + note, same))
    return lines


def check_web_app(original, lean, port, paths, env):
    before, log = run_web_app(original, original, port, paths, env, strict=False)
    if not before:
        raise Problem(f"The original app did not answer on port {port}, so there is nothing to compare with. Its log:\n{log}")
    broken = [path for path, answer in before.items() if not 0 < answer["status"] < 500]
    if broken:
        raise Problem(f"The original app gives an error on {', '.join(broken)}. Choose another page with --check.")
    for strict in (True, False):
        after, log = run_web_app(lean, original, port, paths, env, strict)
        lines = compare_answers(before, after)
        if all(line[3] for line in lines):
            return Check(True, strict, lines)
    return Check(False, False, lines, log)


def run_command(image, args, env, strict):
    options = [part for item in env for part in ("--env", item)]
    if strict:
        options += STRICT
    name = f"{LABEL}-{uuid.uuid4().hex[:12]}"
    try:
        result = docker(
            "run", "--name", name, "--label", LABEL, "--network", "none", *options, image, *args, check=False, timeout=COMMAND_SECONDS,
        )
        return result.returncode, result.stdout, result.stderr.decode("utf-8", "replace").strip()
    finally:
        docker("rm", "-f", "-v", name, check=False)


def check_command(original, lean, args, env):
    code, output, log = run_command(original, args, env, strict=False)
    if code:
        raise Problem(f"The original stops with error {code}, so there is nothing to compare with. Its log:\n{log[-1500:]}")
    for strict in (True, False):
        new_code, new_output, log = run_command(lean, args, env, strict)
        lines = [
            ("Exit code", str(code), str(new_code), code == new_code),
            ("Output", f"{len(output)} bytes", "the same" if output == new_output else "different", output == new_output),
        ]
        if all(line[3] for line in lines):
            return Check(True, strict, lines)
    return Check(False, False, lines, log[-1500:])
