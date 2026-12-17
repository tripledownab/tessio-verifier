"""The conformance setups every release must pass and the key a recorded run of one is stored under.

What belongs here: the one list of setups, shared by the recorder (conformance-harness/run-plan.py) and the
release gate (check-conformance-record.py), so the two cannot disagree about what a release needs or where
a run is filed.

A setup is a suite plan and the variant that plan stores, in the suite's own names. A run is filed under
both, because a key holding only the credential format let a run of one plan stand in for another.

- The HAIP plan in both credential formats, with `direct_post.jwt`, its only response mode with modules.
  HAIP certifies the formats separately. They share almost no verification code below the request.
- The general OpenID4VP plan in both formats with plain `direct_post`, which HAIP excludes. The request is
  signed and fetched by reference as in the HAIP plan. What differs is the response mode and the profile.
- The general plan in the EU Age Verification request shape: client_id_prefix redirect_uri, plain query
  parameters, direct_post. mdoc only as the profile is, with the suite's mDL: its mock wallet issues no
  age verification document type.
"""

import json

HAIP_PLAN = "oid4vp-1final-verifier-haip-test-plan"
GENERAL_PLAN = "oid4vp-1final-verifier-test-plan"

_GENERAL = {"vp_profile": "plain_vp", "client_id_prefix": "x509_hash", "request_method": "request_uri_signed",
            "response_mode": "direct_post"}

_AV = {"vp_profile": "plain_vp", "client_id_prefix": "redirect_uri", "request_method": "url_query",
       "response_mode": "direct_post", "credential_format": "iso_mdl"}

REQUIRED = tuple(
    [(HAIP_PLAN, {"credential_format": f, "response_mode": "direct_post.jwt"}) for f in ("sd_jwt_vc", "iso_mdl")]
    + [(GENERAL_PLAN, _GENERAL | {"credential_format": f}) for f in ("sd_jwt_vc", "iso_mdl")]
    + [(GENERAL_PLAN, _AV)])


def key(plan_name, variant):
    """The record key of a run of plan_name with exactly this variant."""
    return f"{plan_name} {json.dumps(variant or {}, sort_keys=True, separators=(',', ':'))}"


REQUIRED_KEYS = tuple(key(plan, variant) for plan, variant in REQUIRED)
