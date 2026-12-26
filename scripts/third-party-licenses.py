#!/usr/bin/env python3
"""Writes the licences of everything that is compiled into Kite's programs into one file, for the packages.

    scripts/third-party-licenses.py OUT --target TRIPLE [--target TRIPLE] PACKAGE...

It reads what cargo resolved for these packages, without the tools that only build or test them, and takes the
texts from the crates themselves. Needs nothing but cargo and Python.
"""

import argparse
import json
import pathlib
import re
import subprocess

NAMES = re.compile(r"(licen[cs]e|copying|notice|copyright|unlicense)", re.IGNORECASE)


def crates(target, wanted):
    """The packages below `wanted`, by id, as cargo describes them."""
    command = ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target]
    data = json.loads(subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout)
    packages = {p["id"]: p for p in data["packages"]}
    nodes = {n["id"]: n for n in data["resolve"]["nodes"]}
    todo = [i for i, p in packages.items() if p["name"] in wanted and i in data["workspace_members"]]
    if len(todo) != len(wanted):
        raise SystemExit(f"not all of {wanted} are in the workspace")
    seen, done = {}, set()
    while todo:
        i = todo.pop()
        if i in seen or i in done:
            continue
        seen[i] = packages[i]
        if any("proc-macro" in t["kind"] for t in packages[i]["targets"]):
            # It runs while compiling, and so does all below it.
            del seen[i]
            done.add(i)
            continue
        for dep in nodes[i]["deps"]:
            # Not what only builds or tests it.
            if any(kind["kind"] is None for kind in dep["dep_kinds"]):
                todo.append(dep["pkg"])
    own = set(data["workspace_members"])
    # tun2proxy is a copy in vendor/, so it is no registry crate, but it is not Kite's either.
    return {i: p for i, p in seen.items() if i not in own or "/vendor/" in p["manifest_path"].replace("\\", "/")}


def texts(package):
    folder = pathlib.Path(package["manifest_path"]).parent
    files = {f for f in folder.iterdir() if f.is_file() and NAMES.match(f.name)}
    if package["license_file"]:
        files.add(folder / package["license_file"])
    for f in sorted(files):
        yield f.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").strip()


def main():
    args = argparse.ArgumentParser()
    args.add_argument("out", type=pathlib.Path)
    args.add_argument("packages", nargs="+")
    args.add_argument("--target", action="append", required=True)
    args.add_argument("--also", action="append", default=[], help="a line for something that is no crate")
    args = args.parse_args()

    found = {}
    for target in args.target:
        found.update(crates(target, args.packages))
    users = {}
    lines = []
    without = []
    for p in sorted(found.values(), key=lambda p: (p["name"], p["version"])):
        name = f"{p['name']} {p['version']}"
        lines.append(f"{name}: {p['license'] or 'see below'} ({p['repository'] or 'crates.io'})")
        own = list(texts(p))
        for text in own:
            users.setdefault(text, []).append(name)
        if not own:
            without.append(name)

    with args.out.open("w", encoding="utf-8", newline="\n") as out:
        out.write("Kite is free software under the GNU General Public License, version 3 or later.\n")
        out.write("It contains the following programs of others, under their own licences.\n\n")
        out.write("\n".join(lines + args.also) + "\n")
        if without:
            out.write("\nThese come without a text of their own; the licence named above is theirs, and its text is below or in\nKite's own licence: " + ", ".join(without) + "\n")
        for text, names in users.items():
            out.write(f"\n{'=' * 80}\n{', '.join(names)}\n{'=' * 80}\n\n{text}\n")
    print(f"{args.out}: {len(found)} crates, {len(users)} texts")


main()
