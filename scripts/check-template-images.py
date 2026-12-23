#!/usr/bin/env python3
"""Does every catalogue image still exist, and is its publisher still building it?

A template is a static string, so nothing in this repository changes when the image it
names is deleted (MinIO) or its release line is abandoned (`ghost:5`, which kept a known
SQL injection). This asks the registries, and fails on:

  * an image that does not resolve;
  * a moving tag (`:3`, `:latest`) not pushed for MOVING_DAYS: the line is over;
  * a pinned version not pushed for PINNED_DAYS: nobody is looking at the pin.

An old image that is nevertheless the publisher's newest goes into ACCEPTED, with the
reason. Docker Hub is asked through its web API, which does not count against the pull
limit; other registries through the v2 API.

    scripts/check-template-images.py [--self-test]
"""
import datetime
import http.client
import io
import json
import re
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CATALOGUE = Path(__file__).resolve().parent.parent / "tests/fixtures/app-templates.json"
MOVING_DAYS = 120
PINNED_DAYS = 365
# The longest a registry may ask us to wait before the run reports it instead.
MAX_WAIT_SECONDS = 300
# How often a question that got no answer is asked before the run reports that.
TRANSPORT_ATTEMPTS = 4

# image reference -> why its age is not a fault
ACCEPTED = {
    "milesmcc/shynet:v0.13.1": "newest release of the project",
    "harness/gitness:3.0.0-beta.11": "newest image the project publishes under this name",
    "corentinth/it-tools:2024.10.22-7ca5933": "newest release of the project",
    "fallenbagel/jellyseerr:2.7.3": "last image before the project moved to Seerr; "
    "changing the image is a data migration, tracked in the backlog",
    "flowiseai/flowise:latest": "newest release; already recorded as not starting",
    "atinoda/text-generation-webui:default": "newest stable image; only nightlies are newer",
}

ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])

# A full version (1.2.3, v1.2.3-rc1, 2026.08.2) or a date stamp (260728, RELEASE.2025-..).
PINNED = re.compile(r"^(?:.*-)?v?\d+\.\d+\.\d+|^\d{6,8}$|^RELEASE\.|^\d+\.\d+\.\d+")


def is_pinned(tag):
    return bool(PINNED.search(tag))


def split(ref):
    name, _, tag = ref.rpartition(":")
    first = name.split("/")[0]
    if "/" in name and ("." in first or ":" in first):
        return first, name.split("/", 1)[1], tag
    return "docker.io", name if "/" in name else "library/" + name, tag


def stated_wait(headers, now):
    """How long a 429 says to wait, from whichever header the registry sends."""
    if headers.get("Retry-After", "").isdigit():
        return int(headers["Retry-After"])
    if headers.get("X-RateLimit-Reset", "").isdigit():
        return max(int(headers["X-RateLimit-Reset"]) - int(now), 0) + 1
    return 60


def no_answer(error):
    """True when the registry never said anything about the image: the connection broke,
    or a server error. A 404 or a 401 is an answer."""
    if isinstance(error, urllib.error.HTTPError):
        return error.code >= 500
    return isinstance(error, (OSError, http.client.HTTPException))


def get(url, headers=None):
    request = urllib.request.Request(
        url, headers={"User-Agent": "template-image-check", **(headers or {})})
    waited = 0
    unanswered = 0
    while True:
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.load(response)
        except Exception as error:
            if no_answer(error):
                unanswered += 1
                if unanswered >= TRANSPORT_ATTEMPTS:
                    raise
                time.sleep(2 ** unanswered)
                continue
            if not isinstance(error, urllib.error.HTTPError) or error.code != 429:
                raise
            wait = max(stated_wait(error.headers, time.time()), 1)
            waited += wait
            if waited > MAX_WAIT_SECONDS:
                raise
            print(f"      rate limited, waiting {wait}s as asked", file=sys.stderr)
            time.sleep(wait)


def v2_get(host, repo, path, token):
    headers = {"Accept": ACCEPT}
    if token[0]:
        headers["Authorization"] = "Bearer " + token[0]
    try:
        return get(f"https://{host}/v2/{repo}/{path}", headers)
    except urllib.error.HTTPError as error:
        if error.code != 401 or token[0]:
            raise
        challenge = dict(re.findall(r'(\w+)="([^"]*)"',
                                    error.headers.get("WWW-Authenticate", "")))
        realm = challenge.pop("realm")
        query = "&".join(f"{k}={v}" for k, v in challenge.items() if k in ("service", "scope"))
        answer = get(f"{realm}?{query}")
        token[0] = answer.get("token") or answer.get("access_token")
        return v2_get(host, repo, path, token)


def last_push(ref):
    host, repo, tag = split(ref)
    if host == "docker.io":
        return get(f"https://hub.docker.com/v2/repositories/{repo}/tags/{tag}")["tag_last_pushed"]
    token = [None]
    manifest = v2_get(host, repo, f"manifests/{tag}", token)
    if "manifests" in manifest:
        pick = next(m for m in manifest["manifests"]
                    if m.get("platform", {}).get("architecture") == "amd64")
        manifest = v2_get(host, repo, f"manifests/{pick['digest']}", token)
    return v2_get(host, repo, f"blobs/{manifest['config']['digest']}", token)["created"]


def fault(ref, age):
    """The complaint about an image last pushed `age` days ago, or None."""
    if ref in ACCEPTED:
        return None
    tag = split(ref)[2]
    kind, limit = ("pinned version", PINNED_DAYS) if is_pinned(tag) else ("moving tag", MOVING_DAYS)
    if age <= limit:
        return None
    return f"{kind} not pushed for {age} days (limit {limit})"


def check(ref):
    try:
        day = datetime.date.fromisoformat(last_push(ref)[:10])
    except Exception as error:  # an image we cannot date is a finding, never a skip
        limited = isinstance(error, urllib.error.HTTPError) and error.code == 429
        what = ("not checked, rate limited" if limited
                else "not checked, no answer" if no_answer(error)
                else "does not resolve")
        return ref, f"{what}: {type(error).__name__}: {error}"[:160]
    return ref, fault(ref, (datetime.date.today() - day).days)


def self_test():
    for tag in ("v1.2.3", "3.2.1", "2026.08.2", "260728", "postgresql-v2.15.1",
                "RELEASE.2025-09-07T16-13-09Z", "26.05.4", "8.0.0.b32245"):
        assert is_pinned(tag), tag
    for tag in ("latest", "3", "6-apache", "v3.3", "1.14", "16-alpine", "release-11", "lts"):
        assert not is_pinned(tag), tag
    assert fault("x/y:5", MOVING_DAYS + 1)
    assert fault("x/y:5", MOVING_DAYS) is None
    assert fault("x/y:1.2.3", MOVING_DAYS + 1) is None
    assert fault("x/y:1.2.3", PINNED_DAYS + 1)
    assert stated_wait({"Retry-After": "7"}, 100) == 7
    assert stated_wait({"X-RateLimit-Reset": "130"}, 100) == 31
    assert stated_wait({}, 100) == 60
    transport_self_test()
    print("self-test ok")


def transport_self_test():
    """A connection that breaks is asked again; an answer is not."""
    real_urlopen, real_sleep = urllib.request.urlopen, time.sleep
    calls = []

    def against(*outcomes):
        calls.clear()

        def fake(request, timeout):
            calls.append(request.full_url)
            outcome = outcomes[min(len(calls), len(outcomes)) - 1]
            if isinstance(outcome, BaseException):
                raise outcome
            return io.BytesIO(outcome)

        urllib.request.urlopen = fake

    reset = urllib.error.URLError(ConnectionResetError(104, "reset"))
    gone = urllib.error.HTTPError("u", 404, "Not Found", {}, None)
    try:
        time.sleep = lambda _: None
        against(TimeoutError("timed out"), reset, b"{}")
        assert get("https://x/y") == {} and len(calls) == 3
        against(gone)
        assert check("ghcr.io/a/b:1")[1].startswith("does not resolve") and len(calls) == 1
        against(reset)
        assert check("ghcr.io/a/b:1")[1].startswith("not checked, no answer")
        assert len(calls) == TRANSPORT_ATTEMPTS
    finally:
        urllib.request.urlopen, time.sleep = real_urlopen, real_sleep


def main():
    if "--self-test" in sys.argv:
        return self_test()
    templates = json.loads(CATALOGUE.read_text())["templates"]
    refs = sorted({t["image"] for t in templates})
    if len(refs) < 100:
        sys.exit(f"only {len(refs)} images read from {CATALOGUE}: the reader has drifted")
    stale_rows = [ref for ref in ACCEPTED if ref not in refs]
    with ThreadPoolExecutor(4) as pool:
        faults = [(ref, why) for ref, why in pool.map(check, refs) if why]
    for ref, why in faults:
        print(f"FAIL  {ref}: {why}")
    for ref in stale_rows:
        print(f"FAIL  {ref}: accepted here but no template uses it, delete the row")
    print(f"{len(refs)} images checked, {len(faults) + len(stale_rows)} finding(s)")
    sys.exit(1 if faults or stale_rows else 0)


if __name__ == "__main__":
    main()
