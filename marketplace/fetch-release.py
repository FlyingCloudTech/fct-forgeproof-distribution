#!/usr/bin/env python3
"""Read-only retrieval of the exact previously verified v1.0.0 assets."""
import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path
from urllib.request import Request, urlopen

REPO = "FlyingCloudTech/fct-forgeproof-distribution"
TAG = "v1.0.0"
REVISION = "e2b8965489373bb818986ef23f84a0b861b306b1"
ASSETS = {
    "fct_forgeproof-1.0.0-py3-none-any.whl": "79568f6abfb9d1ab0013c88027d6fe953bf94fc9b68c86002050d7d631612f7d",
    "fct_forgeproof-1.0.0.tar.gz": "b4f469a8edf5096035624bdf398c67a5dec7747e72bcbc81209c123521705ec0",
    "flyingcloudtech-forgeproof-1.0.0.tgz": "d336e0e0a6121c8facb01f26eaf5ea3c304e97f56947813999b664ba18b514d0",
    "SHA256SUMS": "341ebee3b16526e85844a071e7827fc8301bff9598c60ec0399903b1a8f28096",
}
GROUPS = {"python": tuple(ASSETS)[:2], "node": (tuple(ASSETS)[2],), "all": tuple(ASSETS)}
API = "https://api.github.com/repos/" + REPO
ROOT = "https://github.com/" + REPO + "/releases/download/" + TAG + "/"


def retrieve(url, limit=250000):
    with urlopen(Request(url, headers={"User-Agent": "FCT-ForgeProof-release-readback/1.0"}), timeout=30) as response:
        value = response.read(limit + 1)
    if len(value) > limit:
        raise ValueError("unexpected response size")
    return value


def read_api(path):
    # The Actions runner's shared unauthenticated quota may be exhausted.
    # gh uses the job's scoped, read-only GitHub token only for the GitHub API.
    if os.environ.get("GITHUB_ACTIONS") == "true":
        if not os.environ.get("GH_TOKEN"):
            raise RuntimeError("read-only GitHub Actions token required")
        response = subprocess.check_output(["gh", "api", "repos/" + REPO + path], timeout=30)
        if len(response) > 250000:
            raise ValueError("unexpected API response size")
        return json.loads(response)
    return json.loads(retrieve(API + path))


def fetch(group, target):
    release = read_api("/releases/tags/" + TAG)
    if release["draft"] or release["prerelease"] or release["tag_name"] != TAG:
        raise ValueError("not the accepted public release")
    if {x["name"]: x["digest"] for x in release["assets"]} != {name: "sha256:" + digest for name, digest in ASSETS.items()}:
        raise ValueError("GitHub release digests differ")
    if read_api("/git/ref/tags/" + TAG)["object"]["sha"] != REVISION:
        raise ValueError("tag revision differs")
    target.mkdir(parents=True, exist_ok=False)
    for name in GROUPS[group]:
        content = retrieve(ROOT + name)
        digest = hashlib.sha256(content).hexdigest()
        if digest != ASSETS[name]:
            raise ValueError("byte mismatch: " + name)
        with (target / name).open("xb") as output:
            output.write(content)
        print(name + " sha256:" + digest)
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=tuple(GROUPS))
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    fetch(args.group, args.target)
