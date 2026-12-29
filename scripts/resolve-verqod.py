#!/usr/bin/env python3
"""Resolve the exact reviewed Verqod Git source, without silently moving a checkout.

Development builds can use a sibling worktree. CI and release builds must resolve
the immutable revision and tree in the checked-in lock. Private preview pins
never authorize a public release or require a network connection.
"""
import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
HASH = re.compile(r"[0-9a-f]{40}")
GITHUB = re.compile(r"https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.git")

def git(cwd, *args):
    # Avoid user/global filters, autocrlf transforms, hooks and custom
    # transport configuration during immutable source materialization.
    environment={key:value for key,value in os.environ.items()
                 if not key.startswith("GIT_")}
    environment.update({"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null",
                        "GIT_TERMINAL_PROMPT":"0"})
    return subprocess.check_output(
        ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false",
         "-C", str(cwd), *args],
        text=True, stderr=subprocess.PIPE, env=environment,
    ).strip()

def verify_checkout(path, revision, tree):
    if not path.is_dir() or path.is_symlink() or not (path / "Package.swift").is_file():
        raise ValueError("Verqod checkout is missing or is not a real directory")
    if git(path,"rev-parse","--show-toplevel") != str(path.resolve()):
        raise ValueError("Verqod is not a standalone Git checkout")
    if git(path,"rev-parse","HEAD") != revision or git(path,"rev-parse","HEAD^{tree}") != tree:
        raise ValueError("existing/obtained Verqod revision or tree differs from the lock")
    if git(path,"status","--porcelain","--untracked-files=all","--ignored"):
        raise ValueError("Verqod checkout has local changes or ignored artifacts; refusing to modify or use it")
    # This source-only package needs neither symbolic links nor submodules.
    # Check each committed mode before allowing the checkout into a build.
    entries=git(path,"ls-tree","-r","HEAD").splitlines()
    if any(not entry.startswith(("100644 blob ","100755 blob ")) for entry in entries):
        raise ValueError("Verqod tree contains unsupported link/submodule entries")

def load_lock(path):
    data = json.loads(path.read_text())
    if set(data) != {"schema","mode","repository","revision","tree"} or data["schema"] != 1:
        raise ValueError("invalid Verqod source lock schema")
    if not all(isinstance(data[k],str) and HASH.fullmatch(data[k]) for k in ("revision","tree")):
        raise ValueError("lock must pin a full commit and tree SHA-1")
    if data["mode"] == "private-preview":
        if data["repository"] is not None:
            raise ValueError("private-preview lock may not contain a remote URL")
    elif data["mode"] == "public":
        if not isinstance(data["repository"],str) or not GITHUB.fullmatch(data["repository"]):
            raise ValueError("public lock must contain the authorized HTTPS GitHub repository URL")
    else:
        raise ValueError("unknown source lock mode")
    return data

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--lock", type=pathlib.Path, default=ROOT/"scripts/verqod-source.lock.json")
    p.add_argument("--destination", type=pathlib.Path, default=ROOT.parent/"Verqod")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--check-development", action="store_true")
    group.add_argument("--locked", action="store_true")
    p.add_argument("--source", type=pathlib.Path, help="explicit local repository for private-preview lock")
    p.add_argument("--release", action="store_true", help="requires a public immutable lock; forbids local override")
    a=p.parse_args()
    target=a.destination.absolute()
    try:
        data=load_lock(a.lock)
        if a.check_development:
            if a.source or a.release:
                raise ValueError("development check cannot override release constraints")
            if not target.is_dir() or target.is_symlink() or not (target/"Package.swift").is_file():
                raise ValueError("place a Verqod checkout beside Keynod (see docs/RELEASING.md)")
            print("Verqod development checkout found (not locked)")
            return
        if a.release and (data["mode"]!="public" or a.source):
            raise ValueError("public release blocked: an authorized public Verqod source lock is required")
        revision,tree=data["revision"],data["tree"]
        if target.exists() or target.is_symlink():
            verify_checkout(target,revision,tree)
            print(f"Verqod verified: {revision} ({tree})")
            return
        if data["mode"]=="private-preview":
            if not a.source:
                raise ValueError("private-preview lock: provide --source /path/to/local/Verqod repository")
            source=a.source.resolve(strict=True)
            if not source.is_dir() or not (source/".git").exists():
                raise ValueError("private source must be a local Git repository")
            location=str(source)
        else:
            if a.source:
                raise ValueError("public lock forbids local source overrides")
            location=data["repository"]
        if not target.parent.is_dir():
            raise ValueError("destination parent must already exist")
        with tempfile.TemporaryDirectory(prefix=".verqod-resolve-",dir=target.parent) as work:
            checkout=pathlib.Path(work)/"checkout"
            checkout.mkdir()
            git(checkout,"init","-q")
            # Fetch only the immutable commit; do not read from the caller's
            # dirty worktree, clone submodules, or copy ignored keys/files.
            git(checkout,"fetch","--no-tags","--depth=1","--",location,revision)
            git(checkout,"checkout","--detach","FETCH_HEAD")
            verify_checkout(checkout,revision,tree)
            if target.exists() or target.is_symlink():
                raise ValueError("destination appeared while resolving; refusing to overwrite")
            checkout.rename(target)
        print(f"Verqod verified: {revision} ({tree})")
    except (ValueError,OSError,subprocess.CalledProcessError,json.JSONDecodeError) as e:
        print(f"Verqod resolution refused: {e}",file=sys.stderr)
        sys.exit(1)

if __name__=="__main__": main()
