"""Turns the results into a short text for the terminal and a page to read or share."""

import re
import shlex
from datetime import datetime
from html import escape

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def megabytes(size):
    return f"{size / 1_000_000:.0f} MB" if size >= 10_000_000 else f"{size / 1_000_000:.1f} MB"


def less(before, after):
    return f"{round(100 * (before - after) / before)}% less" if before and after < before else "no change" if before == after else "more"


def count(vulnerabilities):
    return {s: sum(v["severity"] == s for v in vulnerabilities) for s in SEVERITIES}


def listed(names):
    return ", ".join(names) if names else "none"


def rows(result):
    """(what, before, after, better) for everything that was measured in both images."""
    before, after = result["before"], result["after"]
    lines = [
        ("Size of all files", megabytes(before["size"]), megabytes(after["size"]), after["size"] < before["size"]),
        ("Files", f"{before['files']:,}", f"{after['files']:,}", after["files"] < before["files"]),
        ("Programs", str(before["programs"]), str(after["programs"]), after["programs"] < before["programs"]),
        ("System packages, whole or in part", str(before["os_packages"]), str(after["os_packages"]), after["os_packages"] < before["os_packages"]),
        ("Python packages", str(before["python_packages"]), str(after["python_packages"]), after["python_packages"] < before["python_packages"]),
        ("Shells", listed(before["shells"]), listed(after["shells"]), len(after["shells"]) < len(before["shells"])),
        ("Installers", listed(before["installers"]), listed(after["installers"]), len(after["installers"]) < len(before["installers"])),
        ("Programs that run with extra rights", str(len(before["setuid"])), str(len(after["setuid"])), len(after["setuid"]) < len(before["setuid"])),
        ("Runs as administrator", "yes" if result["was_root"] else "no", "no", result["was_root"]),
    ]
    old, new = result["scans"]
    if old is not None and new is not None:
        lines.insert(0, ("Known vulnerabilities", str(len(old)), str(len(new)), len(new) < len(old)))
    return lines


def verdict(result):
    check = result["check"]
    if not check.works:
        return "The app does not work in the lean image, so no lean image was saved."
    if not check.strict:
        return "The lean image passed the checks, but not with the strict settings."
    return "The lean image passed the checks, also with strict settings."


def run_command(result):
    parts = ["docker", "run"]
    if result["check"].strict:
        parts += ["--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
    if result["port"]:
        parts += ["-p", f"127.0.0.1:{result['port']}:{result['port']}"]
    return shlex.join([*parts, result["output"]])


def summary(result):
    lines = [verdict(result), ""]
    width = max(len(row[0]) for row in rows(result))
    lines += [f"  {what:<{width}}  {before:>12}  ->  {after}" for what, before, after, _ in rows(result)]
    if result["scans"][0] is None:
        lines += ["", "  Vulnerabilities were not checked."]
    if result["check"].works:
        lines += ["", "Start it with:", "  " + run_command(result)]
    elif result["check"].log:
        lines += ["", "The last lines from the app:", result["check"].log]
        lines += ["", "If a file is missing, run again with --keep and the path of that file."]
    return "\n".join(lines)


def vulnerability_section(result):
    old, new = result["scans"]
    if old is None or new is None:
        return "<section><h2>Known vulnerabilities</h2><p>These were not checked in this run.</p></section>"
    before, after = count(old), count(new)
    head = "".join(f"<th scope='col'>{s.capitalize()}</th>" for s in SEVERITIES)
    table = "".join(
        f"<tr><th scope='row'>{name}</th>{''.join(f'<td>{numbers[s]}</td>' for s in SEVERITIES)}</tr>"
        for name, numbers in (("Original", before), ("Lean", after))
    )
    order = {s: i for i, s in enumerate(SEVERITIES)}
    fixable = sorted((v for v in new if v["fixed"]), key=lambda v: (order.get(v["severity"], 9), v["package"], v["id"]))
    text = "<p>A scanner finds these by comparing package versions with public lists. One that affects several packages counts for each of them. Not every one can be abused in your app.</p>"
    if fixable:
        items = "".join(
            f"<tr><th scope='row'>{escape(v['package'])}</th><td>{escape(v['severity'].capitalize())}</td><td>{escape(v['id'])}</td>"
            f"<td>{escape(v['installed'])}</td><td>{escape(v['fixed'])}</td></tr>" for v in fixable[:50]
        )
        text += (
            f"<h3>{len(fixable)} left that an update fixes</h3><p>Update these in the original image, build it again, and run Lean Machine again.</p>"
            "<div class='wide'><table><thead><tr><th scope='col'>Package</th><th scope='col'>Severity</th><th scope='col'>Number</th>"
            f"<th scope='col'>Now</th><th scope='col'>Fixed in</th></tr></thead><tbody>{items}</tbody></table></div>"
        )
    elif new:
        text += "<p>For the ones that are left, there is no update yet.</p>"
    return f"<section><h2>Known vulnerabilities</h2><div class='wide'><table class='numbers'><thead><tr><td></td>{head}</tr></thead><tbody>{table}</tbody></table></div>{text}</section>"


STYLE = """
:root{--paper:#fff;--ink:#14213d;--soft:#5b6478;--line:#c9cfda;--kept:#0b6e4f;--gone:#e4e8ef;--bad:#b3261e}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:1rem/1.55 "Segoe UI",system-ui,sans-serif}
main{max-width:58rem;margin:auto;padding:2.5rem 1.25rem 4rem}
h1,h2,h3,.scale b{font-family:Bahnschrift,"DIN Alternate","Roboto Condensed","Arial Narrow",sans-serif;font-weight:600;line-height:1.15}
h1{font-size:2.4rem;margin:0;overflow-wrap:anywhere}h2{font-size:1.5rem;margin:3rem 0 .75rem}h3{font-size:1.1rem;margin:1.75rem 0 .25rem}
p{margin:.4rem 0;max-width:42rem}.when{color:var(--soft)}
.verdict{font-size:1.2rem;margin-top:1rem;padding-left:.9rem;border-left:.35rem solid var(--kept)}.verdict.bad{border-color:var(--bad)}
.scale{margin:2.5rem 0 0}.scale p{display:flex;justify-content:space-between;gap:1rem;max-width:none}.scale b{font-size:1.5rem}
.bar{height:3.25rem;background:repeating-linear-gradient(135deg,var(--gone) 0 .5rem,var(--paper) .5rem 1rem);border:1px solid var(--line)}
.bar i{display:block;height:100%;background:var(--kept)}
.wide{overflow-x:auto}table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.5rem .75rem .5rem 0;border-bottom:1px solid var(--line);font-weight:400;vertical-align:top}
thead th{color:var(--soft)}td{font-variant-numeric:tabular-nums}.better{color:var(--kept);font-weight:600}.worse{color:var(--bad);font-weight:600}
pre{background:#f1f3f7;padding:1rem;overflow-x:auto;font:.9rem/1.5 Consolas,ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
li{margin:.4rem 0;max-width:42rem}
@media print{.bar,.bar i{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
"""


def page(result, now=None):
    before, after, check = result["before"], result["after"], result["check"]
    now = now or datetime.now()
    percent = min(100, 100 * after["size"] / before["size"])
    measured = "".join(
        f"<tr><th scope='row'>{escape(what)}</th><td>{escape(old)}</td><td{' class=better' if better else ''}>{escape(new)}</td></tr>"
        for what, old, new, better in rows(result)
    )
    checks = "".join(
        f"<tr><th scope='row'>{escape(what)}</th><td>{escape(old)}</td><td class='{'better' if same else 'worse'}'>{escape(new)}</td></tr>"
        for what, old, new, same in check.lines
    )
    notes = "".join(f"<li>{escape(note)}</li>" for note in result["notes"])
    notes = f"<section><h2>Good to know</h2><ul>{notes}</ul></section>" if notes else ""
    if check.works:
        strict = "It cannot change its own files, has no administrator rights and cannot get them." if check.strict else "The app needs to write files or needs extra rights, so the strict settings were left out. If it only writes to one folder, give it a volume there and try the strict settings yourself."
        ending = f"<section><h2>Start the lean image</h2><p>{strict} Add the settings your app normally gets, such as <code>-e NAME=VALUE</code>.</p><pre>{escape(run_command(result))}</pre></section>"
    else:
        ending = f"<section><h2>Last lines from the app</h2><p>If a file is missing, run again with --keep and the path of that file.</p><pre>{escape(check.log or 'The app wrote nothing.')}</pre></section>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lean Machine: {escape(result['image'])}</title><style>{STYLE}</style></head><body><main>
<h1>{escape(result['image'])}</h1><p class="when">Lean Machine, {now.day} {now:%B %Y}</p>
<p class="verdict{'' if check.works else ' bad'}">{escape(verdict(result))}</p>
<div class="scale"><p><b>{megabytes(after['size'])} kept</b><span>of {megabytes(before['size'])}, {less(before['size'], after['size'])}</span></p>
<div class="bar" role="img" aria-label="{percent:.0f}% of the original size was kept"><i style="width:{percent:.1f}%"></i></div></div>
<section><h2>Before and after</h2><div class="wide"><table><thead><tr><td></td><th scope="col">Original</th><th scope="col">Lean</th></tr></thead><tbody>{measured}</tbody></table></div></section>
<section><h2>Does it still work?</h2><p>Both images got the same requests, without internet access. Only these were tested, so also try your app yourself.</p>
<div class="wide"><table><thead><tr><td></td><th scope="col">Original</th><th scope="col">Lean</th></tr></thead><tbody>{checks}</tbody></table></div></section>
{vulnerability_section(result)}{notes}{ending}
<section><h2>System packages that stayed</h2><p>Often only a few files of each. Their records were kept, so scanners can still see them.</p><p>{escape(listed(result['packages']))}</p></section>
</main></body></html>
"""


def write_report(result, folder):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (re.sub(r"[^a-zA-Z0-9._-]+", "-", result["image"]).strip("-.") + ".html")
    path.write_text(page(result), "utf-8")
    return path
