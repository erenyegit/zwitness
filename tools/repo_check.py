"""Checks that MANIFEST.sha256 lists exactly the files of the repository with their hashes, and
that the links and file names in README.md exist. No network: web links are not followed.

Usage: python3 -I repo_check.py          exit 0 if everything fits
       python3 -I repo_check.py --write  writes MANIFEST.sha256 anew
"""

import hashlib
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = "MANIFEST.sha256"


def git(*args):
    r = subprocess.run(["git", "-C", ROOT, *args], check=True, stdout=subprocess.PIPE)
    return sorted(n for n in r.stdout.decode().split("\0") if n)


def digest(name):
    with open(os.path.join(ROOT, name), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def anchor(heading):
    """The anchor GitHub gives a heading."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def main():
    # tracked files and new ones that are not ignored
    names = git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
    names = [n for n in names if n != MANIFEST and os.path.exists(os.path.join(ROOT, n))]
    path = os.path.join(ROOT, MANIFEST)
    if sys.argv[1:] == ["--write"]:
        with open(path, "w") as f:
            f.writelines(f"{digest(n)}  {n}\n" for n in names)
        print(f"{len(names)} files written to {MANIFEST}")
        return 0
    if sys.argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    bad = []
    with open(path) as f:
        listed = dict(reversed(line.rstrip("\n").split("  ", 1)) for line in f)
    for n in sorted(set(names) | set(listed)):
        if n not in listed:
            bad.append(f"{n}: not in {MANIFEST}")
        elif n not in names:
            bad.append(f"{n}: in {MANIFEST}, but there is no such file")
        elif listed[n] != digest(n):
            bad.append(f"{n}: differs from {MANIFEST}")
    with open(os.path.join(ROOT, "README.md")) as f:
        text = f.read()
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    anchors = {anchor(h) for h in re.findall(r"^#+ (.+)$", text, flags=re.M)}
    links = re.findall(r"\]\(([^)\s]+)\)", text)
    for link in links:
        if re.match(r"[a-z]+:", link):
            continue
        name, _, part = link.partition("#")
        if name and not os.path.exists(os.path.join(ROOT, name)):
            bad.append(f"README.md: {link}: no such file")
        elif not name and part not in anchors:
            bad.append(f"README.md: {link}: no such heading")
    for b in bad:
        print(b)
    print(f"{len(names)} files, {len(links)} links in README.md: {len(bad)} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
