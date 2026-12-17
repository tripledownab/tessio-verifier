# OpenID Foundation conformance harness

Runs Tessio.Verifier as the verifier under test against the OpenID Foundation's conformance suite,
which plays the wallet. Not part of the solution and never shipped: it exists to produce certification
evidence.

## Why HAIP, and why this matters

The suite publishes four OpenID4VP verifier test plans. Three say so in their own display name:
*"alpha version, may be incomplete or incorrect"* or *"not currently part of certification program"*.
The only one in the certification programme is:

```
oid4vp-1final-verifier-haip-test-plan
```

So certification means the **High Assurance Interoperability Profile**, which is stricter than
OpenID4VP 1.0 alone.

Read from the suite's source at release 5.3.5 (`VP1FinalVerifierTestPlanHaip` and its variant enums), then
checked by asking that suite to create each plan. Check again against a newer suite: this table changes with
it.

| Variant | Value | |
|---|---|---|
| `VPProfile` | `haip` | fixed |
| `client_id_prefix` | `x509_hash` | fixed |
| `request_method` | `request_uri_signed` | fixed |
| `response_mode` | `direct_post.jwt` | **only value with modules**: the suite refuses a HAIP plan with `direct_post` |
| `credential_format` | `sd_jwt_vc` or `iso_mdl` | your choice |

So the only real choice is the credential format. It becomes part of the certification profile
name: **SD-JWT VC and mdoc are separate certifications**. Start with `sd_jwt_vc`.

The suite's variant names are not the wire format identifiers. `sd_jwt_vc` means
`Request:CredentialFormat = "dc+sd-jwt"` here, and `iso_mdl` means `"mso_mdoc"`.

The plan has exactly one configuration field, `client.request_object_trust_anchor_pem`. That is our
request-object signing certificate, which the harness prints on its landing page for copying and
persists between runs so the value you paste stays valid.

`x509_hash` is why `ClientIdentifier.X509Hash` exists. We shipped only `x509_san_dns` before this
work, which could not have been certified.

## What talks to what

Traffic runs opposite to normal testing. The suite is the wallet; we are the verifier.

```
you ──click start──▶ harness :5099
                        │  builds a JAR signed with its cert, stores it
                        ▼
             authorization URI ──▶ suite :8443  (the mock wallet)
                                      │  fetches https://host.docker.internal:5099/verify/request/{id}
                                      │  checks signature + that client_id's hash matches the x5c leaf
                                      │  mints a credential, signs it with its own key
                                      ▼
                        POST ──▶ https://host.docker.internal:5099/verify/callback
                                      │
                        harness verifies and records the outcome
                                      ▼
                        /evidence/{sessionId}  ← screenshot this
```

Two networking facts that otherwise cost an afternoon:

- The suite runs in Docker. `host.docker.internal` resolves **inside** the container but **not** on
  the host, so you browse `localhost:5099` while the suite must be told `host.docker.internal:5099`.
- **HTTPS is required**, for `request_uri` (JAR-5.2) and `response_uri` (OID4VP §8.2). A self-signed
  chain is enough: the suite installs a trust-all X509TrustManager and a `NoopHostnameVerifier`, so
  nothing needs adding to the container's truststore. Kestrel is configured in `Program.cs` from
  `PublicBaseUri`, so changing that one value moves both URIs.
- **The signing leaf must not be self-signed** (HAIP 1.0 §5). The harness mints a throwaway CA and
  issues the leaf from it, sending only the leaf in `x5c`: the suite refuses a chain that contains the
  configured trust anchor, and the library refuses one that holds a self-signed certificate. The **CA**
  is what goes in the plan's `client.request_object_trust_anchor_pem`; the **leaf** is what `client_id`
  hashes.
- The library derives `response_uri` from `Request.Host`, which is correct behind a proxy. There is no
  proxy here, so the harness rewrites the host to `PublicBaseUri` on every request. Without that,
  `response_uri` would be `localhost:5099`, which inside the container means the container itself: the
  wallet posts to itself, the session sits pending until it expires, and nothing in either log says why.

## Setup

Start the suite (no local Java build needed; the suite wants Java 21):

```sh
cd <wherever>/conformance-suite
docker compose -f docker-compose-prebuilt.yml up -d
# https://localhost:8443
```

Create the test plan in the suite UI, choose `oid4vp-1final-verifier-haip-test-plan` and your
`credential_format`, then note the authorization endpoint and issuer it gives you. Work through
"The order to do it in" below rather than this section alone, because the PEM has to go the other way
first. Then:

```sh
cd tools/conformance-harness
cat > appsettings.Local.json <<'JSON'
{
  "Suite": {
    "AuthorizationEndpoint": "https://localhost.emobix.co.uk:8443/test/a/<alias>/authorize",
    "Issuer": "https://localhost.emobix.co.uk:8443/test/a/<alias>/",
    "TrustAnchors": []
  }
}
JSON
dotnet run
```

`appsettings.Local.json` is gitignored. The harness refuses to start without both values rather than
guessing, because a wrong endpoint fails as a timeout twenty seconds later with no clue attached.

### Where key material lives

**Outside this working tree.** The harness signs with a leaf its own throwaway CA issues, both kept
between runs (see `HarnessCertificate.cs`), and the private key must not sit in a git working tree at all. `.gitignore` would catch it, but an
ignore rule is one `git add -f`, one edited `.gitignore` or one tool that does not read `.gitignore`
away from failing. A file that is not in the tree cannot be committed.

Point the harness at wherever you keep it. Paths may be absolute or relative to this directory:

```json
{
  "Certificate": {
    "LeafPath":      "/path/to/private-keys/conformance-harness/harness-leaf.pem",
    "KeyPath":       "/path/to/private-keys/conformance-harness/harness-key.pem",
    "AuthorityPath": "/path/to/private-keys/conformance-harness/harness-ca.pem"
  }
}
```

Omit the block entirely and the harness falls back to `harness-leaf.pem`, `harness-key.pem` and
`harness-ca.pem` in this directory. That still works and is still gitignored, but it puts a private key
one mistake away from a public repository. Prefer the explicit paths.

Set `Request:CredentialFormat` in `appsettings.json` to **match the variant you chose**. A mismatch
fails the module for the wrong reason, and you will not see it until the screenshot.

Set `Request:Claim` to a claim the suite's credential carries, which is not the same claim for both
variants. The suite's `urn:eudi:pid:1` credential has no `age_over_18`; its mdoc mDL does. Asking for a
claim the credential lacks is a **silent** failure: the suite logs `filtered_disclosures: 0`, sends a
perfectly valid presentation with nothing disclosed, and the module still verifies. The evidence page
then reads "No claims disclosed", which does not satisfy what the positive modules ask for, "a screenshot
showing that the verifier successfully verified the presented credential (for example, a page displaying
the credential contents)". Use `family_name` for `sd_jwt_vc` and `age_over_18` for `iso_mdl`.

### Trust anchors, and the failure they prevent

`StaticTrustListResolver` trusts an issuer identifier outright only when the credential's key was
resolved from issuer metadata. When the key arrives in an `x5c` or `x5chain` header the identifier
proves nothing (anyone can put a name in a self-signed certificate), so the chain must anchor on a
certificate you configure, and **with no anchors configured every such credential is rejected**.

That failure is nastier than it sounds. The positive modules fail outright, but the negative modules
*still reject*, usually with their own error code beside `issuer_untrusted`, so they look like passes on
a configuration that would refuse every good credential. `run-plan.py` fails any module whose result
carries a trust or key-resolution code, and the evidence page prints a warning on the same codes, so this
does not reach a screenshot.

- **`mso_mdoc`**: anchors are mandatory, because mdoc trust is X.509 only (IACA roots). The harness
  refuses to start without them rather than producing worthless results. The suite publishes the IACA
  root its mdocs chain to at `/mdoc-iaca-root.pem` on its own host, for example
  `https://localhost.emobix.co.uk:8443/mdoc-iaca-root.pem` for a local suite (subject
  `CN=certification.openid.net, O=OpenID Foundation`). Download it, save it outside the repository
  (see "Where key material lives") and list its path in `Suite:TrustAnchors`. Pin the published root
  rather than a certificate copied out of the suite's source or a response's `x5chain`: the suite
  re-mints its Document Signer under that root on a rotation, so the root is the only stable thing to
  pin. Check when it expires with `openssl x509 -in <file> -noout -enddate`.
- **`dc+sd-jwt`**: the suite signs the credential with the key you paste into the plan's
  `credential.signing_jwk`, and sends that JWK's `x5c` as the credential's `x5c` header. Make it a leaf
  issued by a CA of your own, not a self-signed certificate: HAIP 1.0 Final §6.1.1 requires "The X.509
  certificate of the trust anchor MUST NOT be included in the `x5c` JOSE header of the SD-JWT VC". So
  1. mint a CA (`basicConstraints` `CA:TRUE`, key usage `keyCertSign`), and from it an end-entity
     leaf (`CA:FALSE`, key usage `digitalSignature`);
  2. put the leaf's private key and public coordinates in the JWK, and **only the leaf** in its `x5c`
     (a JWK with no `x5c` is accepted by the suite, which then sends no `x5c` header at all);
  3. list the **CA's** path in `Suite:TrustAnchors`.

  A subjectAltName on the leaf naming the suite's host (`DNS:localhost.emobix.co.uk` locally) lets
  the credential's `iss` stand as the issuer name; without one, the leaf's subject names the issuer.
  Keep the CA's private key with the rest of the key material, since a new leaf needs it.
  PEM or DER anchors both load.

## The order to do it in

The two ends need each other's values, so there is one unavoidable back and forth. This order gets it
in a single pass:

1. **Start the harness with placeholder suite values.** It only needs to boot far enough to print its
   certificate; the endpoint being wrong does not matter yet.
2. **Copy the PEM** from the landing page at <https://localhost:5099>.
3. **In the suite**, create the test plan: `oid4vp-1final-verifier-haip-test-plan`, choose
   `credential_format`, paste the PEM into `client.request_object_trust_anchor_pem`. For `sd_jwt_vc`,
   also paste the issuer leaf's JWK into `credential.signing_jwk` (see "Trust anchors" above).
4. **Copy the suite's authorization endpoint and issuer** out of the created plan into
   `appsettings.Local.json`.
5. **Restart the harness.** The certificate persists, so the PEM you pasted in step 3 stays valid.
6. Run the modules.

## Running a module

1. Start the module in the suite.
2. Open <https://localhost:5099> and check the printed configuration matches the variants under test.
3. Click **Start a verification**. The browser follows the authorization URI to the suite.
4. Complete the flow there. The suite posts the presentation back.
5. Open `/evidence/{sessionId}` and screenshot it. Upload that to the module.

Each module finishes as **REVIEW**: the suite cannot decide for you, the screenshot is the evidence.

## Running the whole plan without a browser

`run-plan.py` drives every module from the command line. The suite does all the wallet work itself once
it has the authorization request, so nothing here needs a person clicking.

```sh
# Regression: run every module, compare each against what it should do, exit non-zero on a mismatch.
# About a minute for the whole plan. Run this after changing OpenID4VP behaviour.
python3 run-plan.py --clone-plan <existing-plan-id>

# Evidence: the same, plus screenshot each evidence page and upload it, so the plan completes with the
# artifacts certification needs. Slower, because each module waits to finish.
python3 run-plan.py --clone-plan <existing-plan-id> --evidence

# Release: the regression run, plus the stamp that lets a tag publish. Every setup needs one.
python3 run-plan.py --clone-plan <existing-plan-id> --record ../../conformance-record.json

# Another plan or setup with the same configuration: the general OpenID4VP plan with plain direct_post,
# which HAIP excludes. That plan fixes no variant, so each is named.
python3 run-plan.py --clone-plan <existing-plan-id> --plan-name oid4vp-1final-verifier-test-plan \
  --set-variant vp_profile=plain_vp --set-variant client_id_prefix=x509_hash \
  --set-variant request_method=request_uri_signed --set-variant response_mode=direct_post

# The EU Age Verification request shape: redirect_uri client id, plain query parameters, direct_post. The
# harness serves it with Request:Profile "Av". mdoc only, with the suite's mDL standing in for the age
# verification document type its mock wallet does not issue.
python3 run-plan.py --clone-plan <existing-mdoc-plan-id> --plan-name oid4vp-1final-verifier-test-plan \
  --set-variant vp_profile=plain_vp --set-variant client_id_prefix=redirect_uri \
  --set-variant request_method=url_query --set-variant response_mode=direct_post
```

`--clone-plan` copies an existing plan's configuration, which is where the harness CA and the credential
signing key already live, so a fresh plan needs no new key material. Use `--plan` to run one that
exists. `--harness` moves off the default `https://localhost:5099`.

`--record` is what makes a release possible. It writes the run under its plan and variant, with the git
tree of `src/` and the plan id, into `conformance-record.json`. It refuses, before making a plan, a
setup that `tools/conformance_setups.py` does not list, so a run of one plan cannot stand in for another's.
`release.yml` refuses to publish a tag whose `src` tree
is not recorded for every listed setup. It writes only after the run passes and only against a harness
started with `serve-export.sh`, which exports `HEAD` into a fresh directory, verifies the export file by
file against `HEAD`, builds it isolated from the machine, and stamps the exported commit. So the source
that ran is `HEAD:src`, whatever state the working tree is in. Run it once per setup, stopping the harness and swapping
`appsettings.Local.json` in between: the general plan needs `Request:ResponseMode` `"DirectPost"`. The Age
Verification setup also needs `Request:Profile` `"Av"`. See `RELEASING.md` step 2.

### What the script checks before it creates anything

It used to clone a plan first, so a harness that was not running left an orphan plan in the suite and
then died on a traceback naming neither end. Now it clones only after all of these hold. Each one that
fails says what to do. Once a clone exists, its own modules and, with `--record`, its stored setup are
checked again before any module runs. A refusal there leaves that plan in the suite, though on the current
suite a correct run never meets one.

| Check | Catches |
|---|---|
| the suite serves the plan with 200 | the suite down, including its server stopped behind a still-running nginx (502) and its database stopped (a 500 or a read timeout, depending on timing); a mistyped plan id |
| every module the plan lists is in `EXPECTED` | a module added by the suite, which would otherwise be assumed to pass |
| with `--record`, the suite's `/api/server` version is not older than the newest `release-vX.Y.Z` tag on GitLab | a recording on a suite that lacks modules added since. A regression run on an older suite only warns. The release gate checks the recorded version again at tag time (`tools/oidf_suite.py`) |
| Chrome exists, with `--evidence` | a run that would fail at its first screenshot |
| `{harness}/config` answers with the harness's settings | nothing on the port, something else on it, or a harness built before `/config` existed |
| the plan's `credential_format` and `response_mode` match the harness's | a harness configured for the other plan. The two ends spell both differently, so `HARNESS_FORMAT` and `HARNESS_RESPONSE_MODE` map them, and a value missing from a map stops the run |
| the plan's `client_id_prefix` and `request_method` match the request the harness serves | a signed-request harness run against the Age Verification setup or the reverse. The HAIP plan fixes both per module, so they are read from its module variant |
| the plan's alias is in the harness's authorization endpoint | a harness pointed at the other plan's alias |
| on a regression run, the harness's stamped `src/` tree equals the one on disk here | a stale harness of the SAME variant: built before your last change, in another checkout, or from edits since reverted through git |
| with `--record`, the plan and its variant are a setup `tools/conformance_setups.py` lists | a run of one plan or setup filed where the release gate reads another's |
| with `--record`, the harness was built by `serve-export.sh` from a clean export of `HEAD` | a recording from a working-tree build, whose bytes git's view of the source cannot vouch for |

The stamp row is the one that matters most, because that harness passes every other check and answers
every endpoint correctly with other bytes underneath. The harness build runs `src-tree.sh` and stamps
git's view of `src/` on disk, and the script computes the same view with the same script, so the two
sides share one definition. A commit id would not do, because a harness built from uncommitted edits
never ran the bytes a commit names. The stamp needs `sh`, so a harness built on Windows carries none and
is refused.

**What the stamp does not see.** It is git's view of the source, not a hash of what the compiler read,
and the two differ when:

- a file under `src/` matches `.gitignore`, so git skips it and MSBuild still compiles it;
- a revert restores an old timestamp, so MSBuild skips the recompile and the old bytes stay;
- a file is saved while the build is running, after its project compiled and before the stamp;
- a build file is imported from a directory above the checkout;
- line endings are converted on the way into the working tree.

Each of those was used to write a false record, which is why a recording refuses a working-tree build
and needs `serve-export.sh`. It exports `HEAD` into a directory that did not exist a moment earlier, so
nothing is incremental and no editor has it open, and then VERIFIES every exported file against its blob
in `HEAD` with filters off, refusing on any byte or mode difference, on any missing or extra file, and
on any symlink at all, since the compiler follows a link to bytes git does not hold. That matters because `git archive` applies attributes from `.git/info/attributes` and a global
attributes file as well as the committed ones, which can rewrite line endings, drop a file or run a
filter. The build then turns off every way MSBuild reaches outside the project: the upward search for
`Directory.Build.targets` and `Directory.Packages.props`, which this repository does not have,
`Directory.Build.rsp` response files, imports from the user's MSBuild extensions folder, and the
compiler's discovery of `.editorconfig` and `.globalconfig` above each source file. It runs
under an emptied environment with an explicit allowlist, because MSBuild reads environment variables as
properties. NuGet reads `NuGet.Config` from every directory above a project, so the export sits under
`TMPDIR`, or the user's cache when that is unset, and the script refuses if any ancestor is world- or
group-writable, resolving symlinks first so macOS's `/tmp` is judged as `/private/tmp`; on macOS every
account shares the `staff` group. Still outside what it controls: NuGet's configuration, including a
`NuGet.Config` above the export or in the user profile, and the package cache. They decide the
dependencies, which a record does not describe either. The limits still apply to a regression run from the working tree, which is what that run is for.

**What this defends against, and what it does not.** Every check here is aimed at a working copy in an
accidental state: stale, dirty, reverted, reconfigured, or restarted. A harness stamped as an export
refuses to start inside or below a git checkout, and outside a directory `serve-export.sh` marked as
verified, so a `HarnessExportOf` left set in a shell cannot pass a working-tree build off as an export,
even one copied out of the checkout. None of it stops a person who means to forge a record on their
own machine, who could as easily edit this script; the record is evidence of a procedure followed, not
proof against the person following it.

Before each module the harness's whole `/config` is read again, including an `instance` id that changes on
every start, so a harness restarted or reconfigured between modules stops the run. If a module fails with
an exception, the script asks both ends whether they are healthy and whether the harness is still the same
process. If either end is down, or the harness restarted inside the module, it says so and exits; nothing
is recorded, because `--record` runs after every module passes, so the same command is safe to repeat. If
both are healthy and the harness is the same process, the failure is real and is raised as it is.

Three things the script knows that are easy to get wrong by hand:

- **A module only leaves `WAITING` once its evidence is in.** Starting the next module first claims the
  alias and marks the previous one `INTERRUPTED`, which is not a result you can submit.
- **Hitting the authorization endpoint is not the same as satisfying the suite.** The suite tracks
  "paste the authorization request URI" as an outstanding browser interaction, and closing it takes a
  separate call. Without that the module never finishes.
- **A positive module that discloses nothing is a failure**, even though the suite is happy. The script
  fails the run and points at `Request:Claim`.
- **A module the suite found fault with is a failure**, even when our verifier reached the expected
  verdict. The suite plays the wallet, so it judges our authorization request, and it can log a failure
  and still present. The script reads each module's suite log and fails the module on any `FAILURE` or
  `WARNING` entry, naming the first one, and on a module the suite `INTERRUPTED`. A clean run logs
  neither.

`EXPECTED` in the script says what each module should do. A module missing from it stops the run rather
than being assumed to pass: the suite gains modules over time, and a silent assumption there would
report a pass nobody made.

The script never publishes a plan. Publishing exposes the run and belongs with the decision to certify.

### The negative tests are the point

Most modules are negative: an invalid session transcript, an invalid key-binding JWT signature, an invalid
credential signature, a tampered `sd_hash`, a wrong KB-JWT nonce or audience, an `iat` in the past or the
future, a `vct` nobody asked for, a revoked credential and one on an identifier list. `EXPECTED` in
`run-plan.py` is the list that counts. **Rejecting is the pass.**

That is why `/evidence/{sessionId}` exists rather than reusing the library's built-in status page. The
built-in page prints "Verification failed" without the reason, which cannot distinguish "rejected the
tampered `sd_hash`, exactly as required" from "rejected because the trust list was misconfigured". The
evidence page prints the error codes and messages, the resolved issuer and its trust status, and the
disclosed claims.

## Certifying

Running the tests is free. Going on the record costs a fee to the OpenID Foundation. Run the whole
plan first and fix anything red before paying. See <https://openid.net/certification/> and
`certification@oidf.org`.

## Configuration reference

| Key | Meaning |
|---|---|
| `PublicBaseUri` | Where the suite reaches us. `https://host.docker.internal:5099` on Docker Desktop. |
| `Suite:AuthorizationEndpoint` | The suite's mock wallet endpoint, from the test plan. |
| `Suite:Issuer` | The suite's credential issuer, which we must trust. |
| `Request:CredentialFormat` | `dc+sd-jwt` or `mso_mdoc`. Match the plan variant. |
| `Request:ResponseMode` | `DirectPostJwt` for the HAIP plan, which offers no other value. `DirectPost` for the general plan. |
| `Request:Profile` | `Signed` (the default) for a signed request object fetched by reference. `Av` for the EU Age Verification request in plain query parameters, which needs `DirectPost`. |
| `Request:Claim` | Single claim to request. The suite requires DCQL to name exactly one credential. It must be a claim the suite's credential actually carries: `family_name` for `sd_jwt_vc`, `age_over_18` for `iso_mdl`. |
| `Request:ExpectedVct` | `urn:eudi:pid:1` for the suite's SD-JWT VC credential. |

The signing certificate is a leaf issued by the harness's own throwaway CA, kept between runs. The suite
checks that `client_id`'s hash matches the leaf in `x5c`, not that the chain is publicly trusted, so no
real access certificate is needed and none should be put here.
