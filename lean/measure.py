"""Runs INSIDE an image and prints facts about it as JSON.

The same script measures the original and the lean image, so the report compares
what is really there and not what the tool planned to do.
"""

import ctypes
import importlib.metadata
import json
import os
import re
import stat
import sys

FROM_DOCKER = ("/proc", "/sys", "/dev", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/.dockerenv")
PROGRAM_FOLDERS = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
SHELLS = ("sh", "bash", "dash", "ash", "zsh", "busybox")
INSTALLERS = ("apt", "apt-get", "dpkg", "pip", "pip3")
DOWNLOADERS = ("curl", "wget")


def measure():
    size, files, setuid, seen = 0, 0, [], set()
    for folder, folders, names in os.walk("/"):
        folders[:] = [f for f in folders if os.path.join(folder, f) not in FROM_DOCKER]
        for name in names:
            path = os.path.join(folder, name)
            info = os.lstat(path)
            if path in FROM_DOCKER or not stat.S_ISREG(info.st_mode):
                continue
            files += 1
            if (info.st_dev, info.st_ino) not in seen:
                seen.add((info.st_dev, info.st_ino))
                size += info.st_size
            if info.st_mode & (stat.S_ISUID | stat.S_ISGID):
                setuid.append(path)

    programs = {}
    for folder in dict.fromkeys(map(os.path.realpath, PROGRAM_FOLDERS)):
        for name in os.listdir(folder) if os.path.isdir(folder) else ():
            path = os.path.join(folder, name)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                programs[name] = path
    try:
        with open("/var/lib/dpkg/status", encoding="utf-8", errors="replace") as file:
            packages = len(re.findall(r"^Status: \S+ \S+ installed$", file.read(), re.MULTILINE))
    except OSError:
        packages = 0
    return {
        "size": size, "files": files, "setuid": sorted(setuid), "programs": len(programs),
        "shells": [n for n in SHELLS if n in programs], "installers": [n for n in INSTALLERS if n in programs],
        "downloaders": [n for n in DOWNLOADERS if n in programs], "os_packages": packages,
        "python_packages": len({d.metadata["Name"] for d in importlib.metadata.distributions()}),
        "python": sys.version.split()[0], "broken_modules": broken_modules(),
    }


def broken_modules():
    """Compiled Python modules that cannot load, for example because a library is gone."""
    broken = []
    for root in dict.fromkeys(p for p in map(os.path.realpath, sys.path) if os.path.isdir(p)):
        for folder, _, names in os.walk(root):
            for name in names:
                if re.search(r"\.(cpython-|abi3).*\.so$", name):
                    path = os.path.join(folder, name)
                    try:
                        ctypes.CDLL(path)
                    except OSError:
                        broken.append(path)
    return sorted(set(broken))


if __name__ == "__main__":
    print(json.dumps(measure()))
