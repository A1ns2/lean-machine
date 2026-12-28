# Lean Machine

Makes the Docker image of a Python app smaller and safer, and checks that the app still works.

A normal image holds a small operating system. Your app uses a fraction of it, but an attacker who gets in can use all of it: a shell, an installer, download tools. Lean Machine removes what the app does not need and writes a report with the difference.

![The start of a report: 64 MB kept of 139 MB, and a table with the original and the lean image](screenshot.png)

The result for [Domain Checkup](https://github.com/A1ns2/domain-checkup), a FastAPI app, on 28 December 2026:

| | Original | Lean |
| --- | --- | --- |
| Known vulnerabilities, high | 58 | 14 |
| Known vulnerabilities, all | 241 | 99 |
| Size of all files | 139 MB | 64 MB |
| Programs | 362 | 8 |
| Shells and installers | 8 | 0 |

The scanner listed no update for the 99 that are left. They are in system libraries that Python uses, such as OpenSSL and SQLite. New ones are found every day, so your numbers will differ.

## Try it

You need [Docker](https://www.docker.com/). This builds an app and makes it lean:

```
docker build -t domain-checkup https://github.com/A1ns2/domain-checkup.git
docker compose run --rm lean domain-checkup --port 8000 --check / --check /health
```

The result is a new image, `domain-checkup:lean`, and a report in the `reports` folder. The original image does not change.

For a script instead of a web app, leave out `--port`. Arguments for the script go after `--`:

```
docker compose run --rm lean my-script -- --input example.csv
```

| Option | What it does |
| --- | --- |
| `--port 8000` | The port the app listens on inside the container |
| `--check /health` | A page that must still work. You can repeat it |
| `--keep /usr/bin/ffmpeg` | A file or folder that must stay. You can repeat it |
| `--env NAME=VALUE` | A setting the app needs to start |
| `--output name` | Another name for the lean image |
| `--no-scan` | Skip the search for known vulnerabilities |

## How it works

1. **Measure** the original image.
2. **Collect** what the app needs. The rule: keep everything you added, and remove everything the operating system added, unless something you kept needs it. It finds the needed system libraries by asking the linker (`ldd`).
3. **Check** that the app still works. Both images start without internet access and get the same requests. The lean one first runs with strict settings: a read-only disk, no administrator rights, and no way to get them.
4. **Scan** both images for known vulnerabilities with [Trivy](https://trivy.dev).
5. **Report** the difference.

If the app does not work any more, no lean image is saved.

## An honest score

Scanners find vulnerabilities by reading the list of installed packages. A tool that throws that list away gets a perfect "0 vulnerabilities" while the vulnerable files are still there. Lean Machine keeps the records of every package that is still there, even if only one file of it is left. If Trivy cannot read an image, the run stops instead of showing zero.

## When it cannot know

Some apps load a library or start a program while they run, and nothing in the files says so. The app in [`example`](example) does this on purpose:

```
docker build -t example example
docker compose run --rm lean example --port 9000
```

The check catches it, shows the error, and saves nothing. Then you add the missing files with `--keep`.

## Limits

- It works for Python images based on Debian or Ubuntu, such as `python:3.13-slim`. Alpine does not work.
- The check only covers the pages you name. A part of your app that you do not test can still be broken.
- An image without a shell is harder to debug, because you cannot open a terminal in it.
- A lean image does not repair mistakes in your own code.
- The health check of the original image is not copied.
- The tool controls Docker through its socket, which gives full control over the computer. Only use it on images you trust.

## Files

```
lean/__main__.py   the command and the five steps
lean/collect.py    decides what stays (runs inside the original image)
lean/measure.py    counts what is in an image (runs inside both)
lean/check.py      compares the original and the lean app
lean/probe.py      asks the app for pages
lean/docker.py     talks to Docker and Trivy
lean/report.py     writes the report
```

## Tests

```
pip install pytest
pytest
REAL_IMAGES=1 pytest
```

The last one needs Docker and Linux. It builds small images, makes them lean, and checks the result, including apps that must fail.
