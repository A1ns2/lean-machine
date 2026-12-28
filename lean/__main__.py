"""Lean Machine: makes the Docker image of a Python app smaller and safer, and proves that it still works."""

import argparse
import re
import sys
import tempfile
import uuid
from pathlib import Path

from lean import docker
from lean.check import check_command, check_web_app
from lean.docker import IMAGE_NAME, Problem
from lean.report import summary, write_report

SECRET = re.compile(r"(password|passwd|secret|token|api_?key|private_?key|credential)", re.IGNORECASE)
ROOT = re.compile(r"(|root|0)(:.*)?")
NOBODY = "65534:65534"


def lean_name(image):
    """domain-checkup:latest becomes domain-checkup:lean."""
    name = image.split("@")[0]
    folder, slash, last = name.rpartition("/")
    return f"{folder}{slash}{last.split(':')[0]}:lean"


def plan_settings(config):
    """Decides the settings of the lean image. Returns the config, the user, and notes for the report."""
    notes, config = [], dict(config)
    user = config.get("User") or ""
    runs_as_root = bool(ROOT.fullmatch(user))
    names = [item.split("=")[0] for item in config.get("Env") or []]
    secrets = [name for name in names if SECRET.search(name)]
    if secrets:
        notes.append(f"The image contains settings that look like secrets: {', '.join(secrets)}. Anyone with the image can read them. Pass them when you start the app instead.")
    if (config.get("Healthcheck") or {}).get("Test"):
        notes.append("The health check of the original image was left out, because it usually needs programs that are now gone.")
    if any(re.fullmatch(r"(.*/)?(ba|da)?sh", part) for part in ((config.get("Entrypoint") or []) + (config.get("Cmd") or []))[:1]):
        notes.append('The app is started through a shell, so the shell had to stay. Write CMD as a list, such as CMD ["python", "app.py"], to remove it.')
    return config, NOBODY if runs_as_root else user, runs_as_root, notes


def read_arguments(argv):
    app_args = []
    if "--" in argv:
        split = argv.index("--")
        argv, app_args = argv[:split], argv[split + 1:]
    parser = argparse.ArgumentParser(prog="lean", description=__doc__, epilog="For a script instead of a web app, leave out --port. Put arguments for the script after --")
    parser.add_argument("image", help="the image to make lean, such as my-app:latest")
    parser.add_argument("--port", type=int, help="the port the app listens on inside the container")
    parser.add_argument("--check", action="append", metavar="PATH", help="a page that must still work, such as /health (repeatable, default /)")
    parser.add_argument("--keep", action="append", default=[], metavar="PATH", help="a file or folder that must stay (repeatable)")
    parser.add_argument("--env", action="append", default=[], metavar="NAME=VALUE", help="a setting the app needs to start (repeatable)")
    parser.add_argument("--output", metavar="NAME", help="name of the lean image (default: same name with :lean)")
    parser.add_argument("--report", default="reports", metavar="FOLDER", help="where the report goes (default: reports)")
    parser.add_argument("--no-scan", action="store_true", help="skip the search for known vulnerabilities")
    options = parser.parse_args(argv)
    options.args = app_args
    options.check = options.check or ["/"]
    options.output = options.output or lean_name(options.image)
    if options.check != ["/"] and not options.port:
        parser.error("--check needs --port")
    if app_args and options.port:
        parser.error("arguments after -- only work without --port")
    if not all(re.fullmatch(r"/[!-~]*", path) for path in options.check):
        parser.error("a page starts with / and has no spaces")
    if not all(path.startswith("/") for path in options.keep):
        parser.error("--keep needs a full path, such as /usr/bin/ffmpeg")
    if not IMAGE_NAME.fullmatch(options.output):
        parser.error("--output is not a valid image name")
    if options.output == options.image:
        parser.error("the lean image needs another name than the original")
    return options


def make_lean(options, say=print):
    details = docker.inspect(options.image)
    config, user, was_root, notes = plan_settings(details.get("Config") or {})
    ports = sorted(config.get("ExposedPorts") or {})
    if ports and not options.port:
        raise Problem(f"This image opens a port. Add --port {ports[0].split('/')[0]} so the app can be checked.")
    trial = f"lean-machine-trial:{uuid.uuid4().hex[:12]}"
    with tempfile.TemporaryDirectory() as folder:
        try:
            say(f"1/5  Measuring {options.image}")
            before = docker.measure(options.image)
            say("2/5  Collecting only what the app needs")
            tar = Path(folder) / "lean.tar"
            start = [part[0] for part in (config.get("Entrypoint"), options.args or config.get("Cmd")) if part]
            found = docker.collect(options.image, {"start": start, "keep": options.keep}, tar)
            if found["missing_keep"]:
                raise Problem(f"--keep: {', '.join(found['missing_keep'])} is not in the image.")
            docker.import_image(tar, docker.image_settings(config, user), trial)
            tar.unlink()
            after = docker.measure(trial)
            newly_broken = sorted(set(after["broken_modules"]) - set(before["broken_modules"]))
            say("3/5  Checking that the app still works")
            if options.port:
                check = check_web_app(options.image, trial, options.port, options.check, options.env)
            else:
                check = check_command(options.image, trial, options.args, options.env)
            if newly_broken:
                check.works = False
                check.log = "These modules no longer load: " + ", ".join(newly_broken) + "\n" + check.log
            scans = (None, None)
            say("4/5  Searching for known vulnerabilities" if not options.no_scan else "4/5  Skipping the vulnerability search")
            if not options.no_scan:
                scans = docker.scan(options.image, folder), docker.scan(trial, folder)
            if check.works:
                docker.docker("tag", trial, options.output)
        finally:
            docker.docker("rmi", trial, check=False)  # an image that passed keeps its other name
    result = {
        "image": options.image, "output": options.output, "port": options.port, "before": before, "after": after, "check": check,
        "was_root": was_root, "user": user, "notes": notes, "scans": scans, "packages": found["packages"],
    }
    say("5/5  Writing the report")
    return result, write_report(result, Path(options.report))


def main(argv=None):
    options = read_arguments(sys.argv[1:] if argv is None else argv)
    try:
        result, path = make_lean(options)
    except Problem as problem:
        print(f"\nStopped: {problem}", file=sys.stderr)
        return 2
    print("\n" + summary(result) + f"\n\nReport: {path}")
    return 0 if result["check"].works else 1


if __name__ == "__main__":
    sys.exit(main())
