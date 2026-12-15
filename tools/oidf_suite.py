"""The newest released OpenID Foundation conformance suite and whether a given suite version is behind it.

What belongs here: the one answer to "is this suite current", shared by the recorder
(conformance-harness/run-plan.py) and the release gate (check-conformance-record.py), so the two cannot
disagree about it.

WHY IT EXISTS. A release used to be recorded against whatever suite the machine had. Nothing compared that
with what the OpenID Foundation had published since. A suite months behind once lacked the revocation and
wrong-vct modules and issued no credential with a status list, while every release record still read as a
full pass. So the recorder refuses to record on a suite older than the newest release. The gate refuses a
record whose suite has since been superseded.

FAILS CLOSED. When the newest release cannot be read, nothing here guesses: the caller stops. A record that
could not be compared is not a current one.
"""

import json
import re
import urllib.request

# The suite's GitLab project, public and readable without a token. Its releases are tags named release-vX.Y.Z.
TAGS_URL = ("https://gitlab.com/api/v4/projects/openid%2Fconformance-suite/repository/tags"
            "?order_by=version&sort=desc&per_page=20&search=%5Erelease-v")

_RELEASE_TAG = re.compile(r"release-v([0-9]+)\.([0-9]+)\.([0-9]+)")
_VERSION = re.compile(r"([0-9]+)\.([0-9]+)\.([0-9]+)")


class SuiteVersionUnknown(Exception):
    """Either the newest release or a version to compare with it could not be read."""


def parse_version(text):
    """'5.3.5' as (5, 3, 5); SuiteVersionUnknown for anything else."""
    match = _VERSION.fullmatch(text) if isinstance(text, str) else None
    if not match:
        raise SuiteVersionUnknown(f"'{text}' is not a suite version of the form X.Y.Z")
    return tuple(int(part) for part in match.groups())


def newest_release(timeout=20):
    """The newest released suite version as (major, minor, patch), read from the project's tags."""
    try:
        with urllib.request.urlopen(TAGS_URL, timeout=timeout) as response:
            tags = json.load(response)
    except Exception as e:
        raise SuiteVersionUnknown(f"the suite's release tags could not be read from GitLab: {e}") from e
    versions = [tuple(int(p) for p in m.groups())
                for t in tags if isinstance(t, dict) and (m := _RELEASE_TAG.fullmatch(str(t.get("name", ""))))]
    if not versions:
        raise SuiteVersionUnknown("GitLab listed no release-vX.Y.Z tag for the suite")
    return max(versions)


def behind(version_text, newest):
    """Why version_text is older than newest; None when it is not."""
    version = parse_version(version_text)
    if version < newest:
        return (f"suite {version_text} is older than the newest release, "
                f"{'.'.join(str(p) for p in newest)}")
    return None
