"""Runs INSIDE the original image and writes the lean file system to stdout as a tar.

The rule: keep everything you added, and remove everything the operating system
added, unless something you kept needs it.

It uses only the standard library, because it runs with the Python of the image.
"""

import glob
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import sysconfig
import tarfile

DPKG = "/var/lib/dpkg"
# Never copied: made by the kernel, by Docker, or left over from installing
SKIP = (
    "/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/var/cache", "/var/log", "/var/lib/apt", DPKG,
    "/var/lib/pam", "/var/lib/systemd", "/var/lib/ucf", "/var/lib/shells.state", "/root/.cache", "/root/.bashrc", "/root/.profile",
    "/.dockerenv", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/etc/mtab", "/etc/alternatives", "/etc/apt",
    "/etc/pam.d", "/etc/pam.conf", "/etc/systemd", "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/passwd-",
    "/etc/group-", "/etc/subuid", "/etc/subgid", "/etc/subuid-", "/etc/subgid-", "/etc/.pwd.lock", "/etc/machine-id", "/etc/shells",
    "/etc/environment", "/etc/rc0.d", "/etc/rc1.d", "/etc/rc2.d", "/etc/rc3.d", "/etc/rc4.d", "/etc/rc5.d", "/etc/rc6.d", "/etc/rcS.d",
)
# Files from the operating system that Python programs use without linking to them
ALWAYS = (
    "/etc/os-release", "/etc/debian_version", "/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/ld.so.cache",
    "/etc/ssl", "/usr/lib/ssl", "/etc/localtime", "/etc/timezone", "/usr/share/zoneinfo", "/usr/lib/locale/C.utf8",
    "/etc/mime.types", "/etc/services", "/etc/protocols",
)
# Parts of Python that only developers need. Paths are relative to the Python folder.
PYTHON_WASTE = (
    "include", "share/man", "share/doc", "lib/pkgconfig",
    "bin/pip", "bin/pip3*", "bin/idle*", "bin/2to3*", "bin/pydoc*", "bin/python*-config",
    "lib/python3*/test", "lib/python3*/idlelib", "lib/python3*/turtledemo", "lib/python3*/ensurepip", "lib/python3*/lib2to3",
    "lib/python3*/config-*", "lib/python3*/site-packages/pip", "lib/python3*/site-packages/pip-*.dist-info",
)


def inside(path, folders):
    return any(path == folder or path.startswith(folder.rstrip("/") + "/") for folder in folders)


def real_name(path):
    """The path with links in its folders resolved, but not the last part (/lib/x becomes /usr/lib/x)."""
    folder, name = os.path.split(path)
    return os.path.join(os.path.realpath(folder), name)


def package_files():
    """Says for each file of the operating system which package it came from."""
    owners = {}
    for listing in glob.glob(DPKG + "/info/*.list"):
        package = os.path.basename(listing)[: -len(".list")].split(":")[0]
        with open(listing, encoding="utf-8", errors="surrogateescape") as lines:
            for line in lines:
                path = line.rstrip("\n")
                if path and path != "/.":
                    owners[real_name(path)] = package
    return owners


def python_folders():
    paths = [sysconfig.get_path("stdlib"), sysconfig.get_path("platstdlib"), *sys.path]
    return {os.path.realpath(p) for p in paths if p and os.path.isdir(p) and p != "/"}


def python_waste():
    found = set()
    for prefix in {sys.prefix, sys.base_prefix}:
        for pattern in PYTHON_WASTE:
            found.update(real_name(path) for path in glob.glob(os.path.join(prefix, pattern)))
    return tuple(found)


def is_elf(path):
    try:
        with open(path, "rb") as file:
            return file.read(4) == b"\x7fELF"
    except OSError:
        return False


def read_ldd(output):
    """Returns the libraries that were found and the names of those that were not."""
    found = set(re.findall(r"^\s+(?:\S+ => )?(/.+?) \(0x", output, re.MULTILINE))
    missing = set(re.findall(r"^\s+(\S+) => not found", output, re.MULTILINE))
    return found, missing


class Collection:
    def __init__(self):
        self.paths = set()

    def add(self, path):
        """Adds a path, every link on the way to it, and what the links point to."""
        done, todo, hops = "/", [part for part in path.split("/") if part], 0
        while todo:
            part = todo.pop(0)
            if part == ".":
                continue
            if part == "..":
                done = os.path.dirname(done)
                continue
            step = os.path.join(done, part)
            if not os.path.lexists(step):
                return
            self.paths.add(step)
            if os.path.islink(step):
                hops += 1
                if hops > 40:
                    return
                target = os.readlink(step)
                todo = [p for p in target.split("/") if p] + todo
                done = "/" if target.startswith("/") else done
            else:
                done = step

    def add_tree(self, path):
        self.add(path)
        for folder, folders, files in os.walk(os.path.realpath(path)):
            for name in folders + files:
                self.add(os.path.join(folder, name))

    def add_libraries(self, missing):
        checked = set()
        while True:
            files = sorted(p for p in self.paths - checked if os.path.isfile(p) and not os.path.islink(p) and is_elf(p))
            checked |= self.paths
            if not files:
                return
            for start in range(0, len(files), 100):
                result = subprocess.run(["ldd", *files[start:start + 100]], capture_output=True, text=True, errors="replace")
                found, not_found = read_ldd(result.stdout)
                missing |= not_found
                for library in found:
                    self.add(library)


def add_start_program(keep, program):
    """Adds the program that starts the container, and what runs it if it is a script."""
    path = shutil.which(program)
    if not path:
        return
    keep.add(path)
    with open(path, "rb") as file:
        first = file.readline(200).decode("utf-8", "replace")
    if first.startswith("#!") and first[2:].split():
        words = first[2:].split()
        keep.add(words[0])
        if os.path.basename(words[0]) == "env" and len(words) > 1:
            interpreter = shutil.which(words[-1])
            if interpreter:
                keep.add(interpreter)


def collect(options):
    owners, python, waste = package_files(), python_folders(), python_waste()
    keep = Collection()
    loose_links = []
    for folder, folders, files in os.walk("/"):
        folders[:] = [f for f in folders if not inside(os.path.join(folder, f), SKIP + waste)]
        for name in folders + files:
            path = os.path.join(folder, name)
            if inside(path, SKIP + waste) or (path in owners and not inside(path, python)):
                continue
            if os.path.islink(path):
                loose_links.append(path)
            else:
                keep.add(path)

    keep.add(sys.executable)
    for path in ALWAYS:
        keep.add_tree(path)
    for program in options["start"]:
        add_start_program(keep, program)
    missing_keep = []
    for path in options["keep"]:
        if os.path.lexists(path):
            keep.add_tree(path)
        else:
            missing_keep.append(path)
    for pattern in ("libnss_files.so*", "libnss_dns.so*", "libresolv.so*"):  # used for looking up names
        for library in glob.glob("/usr/lib/*/" + pattern) + glob.glob("/lib/*/" + pattern):
            keep.add(library)
    missing = set()
    keep.add_libraries(missing)
    # A link is only useful if what it points to is still there
    for link in loose_links:
        if os.path.realpath(link) in keep.paths:
            keep.add(link)

    names = {os.path.basename(p) for p in keep.paths}
    packages = {owners[p] for p in keep.paths if p in owners and not os.path.isdir(p)}
    for package in packages:
        keep.add(f"/usr/share/doc/{package}/copyright")  # licences ask to keep these
    notes = {"missing_libraries": sorted(missing - names), "missing_keep": missing_keep, "packages": sorted(packages)}
    return keep.paths, packages, notes


def package_records(packages):
    """The original records of the packages that are still (partly) there.

    Without these a scanner cannot see the packages, and would wrongly report
    zero vulnerabilities.
    """
    with open(DPKG + "/status", encoding="utf-8", errors="surrogateescape") as file:
        records = file.read().split("\n\n")
    kept = [r.strip("\n") for r in records if (m := re.match(r"Package: (\S+)", r.lstrip("\n"))) and m[1] in packages]
    return "".join(record + "\n\n" for record in kept).encode("utf-8", "surrogateescape")


def write_tar(paths, records, output):
    with tarfile.open(fileobj=output, mode="w|", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(paths):
            info = tar.gettarinfo(path, path.lstrip("/"))
            if info is None or not (info.isreg() or info.isdir() or info.issym() or info.islnk()):
                continue
            info.mode &= ~(stat.S_ISUID | stat.S_ISGID)  # programs that run with someone else's rights
            if info.isreg():
                with open(path, "rb") as file:
                    tar.addfile(info, file)
            else:
                tar.addfile(info)
        for folder, mode in (("tmp", 0o1777), ("var/tmp", 0o1777), ("var/lib", 0o755), ("var/lib/dpkg", 0o755)):
            if "/" + folder not in paths:
                info = tarfile.TarInfo(folder)
                info.type, info.mode = tarfile.DIRTYPE, mode
                tar.addfile(info)
        info = tarfile.TarInfo("var/lib/dpkg/status")
        info.size, info.mode = len(records), 0o644
        tar.addfile(info, io.BytesIO(records))


if __name__ == "__main__":
    if not os.path.exists(DPKG + "/status"):
        sys.exit("NOT_DEBIAN")
    all_paths, all_packages, all_notes = collect(json.loads(sys.argv[1]))
    write_tar(all_paths, package_records(all_packages), sys.stdout.buffer)
    sys.stderr.write("NOTES " + json.dumps(all_notes) + "\n")
