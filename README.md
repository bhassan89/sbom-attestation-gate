# sbom-attestation-gate

`sbom-gate` is a CI gate for container images. It checks that an image is
signed, that its SBOM is attached as a signed in-toto attestation for that
exact digest, and that the SBOM and the vulnerability scans of it pass a
policy: CVE limits, an allowlist with expiry dates, banned licenses, required
SBOM fields and a maximum SBOM age. Signatures are verified offline with a
cosign public key and the Go standard library; the `cosign` binary is not
needed.

`deploy/kyverno/` has the admission-side counterpart: a Kyverno
`ClusterPolicy` that checks the same signature and attestation when a pod is
created.

## Threat model

The pipeline produces an image, an SBOM, a signature and scan results. The
gate decides whether the image may be promoted. What it defends against:

- **An unsigned or foreign image.** Someone pushes an image to the registry
  outside the pipeline. It has no signature from the release key.
- **Signature or attestation reuse.** A valid signature or attestation copied
  from another image. The signature verifies, but the payload names another
  manifest digest. The gate compares the signed digest with the digest being
  gated, not just the signature.
- **A tampered SBOM.** The SBOM is edited after signing to drop a vulnerable
  or banned package. The attestation signature covers the SBOM bytes through
  the DSSE PAE encoding, so any edit breaks it. An unsigned SBOM passed with
  `--sbom` has no such protection, and `gate.requireAttestation` makes the
  gate refuse to run on one.
- **Payload type confusion.** DSSE signs `payloadType` together with the
  payload, so a signed blob of one type cannot be replayed as an in-toto
  statement.
- **A stale SBOM.** An SBOM from an earlier build of the same tag. Caught by
  `sbom.maxAge` and by comparing the SBOM subject digest with the gated
  digest.
- **The scan and the SBOM disagree.** The scanner looked at a different image
  than the SBOM describes. Packages in the scan that are not in the SBOM are
  reported.
- **Exceptions that never end.** Every allowlist entry needs an expiry date
  and a reason, expired entries stop suppressing and are reported, and entries
  that match nothing are reported so they can be removed.

Out of scope: a compromised signing key (the gate trusts whatever the key
signed), a compromised CI runner that signs a malicious build, and
vulnerabilities the scanners do not know about. Keyless signing (Fulcio
certificates, Rekor transparency log) is not verified; see Limitations.

## What it checks

| ID | Check | Severity |
|----|-------|----------|
| SBOM001 | component missing a field from `sbom.requiredFields` | medium |
| SBOM002 | SBOM older than `sbom.maxAge` | high |
| SBOM003 | SBOM has no timestamp but its age must be checked | high |
| SBOM004 | SBOM lists no components | high |
| SBOM005 | SBOM subject digest is not the gated image | high |
| LIC001 | component license cannot be satisfied without a banned license | high |
| VULN001 | more critical vulnerabilities than `maxCritical` | critical |
| VULN002 | more high vulnerabilities than `maxHigh` | high |
| VULN003 | allowlist entry has expired | medium |
| VULN004 | allowlist entry matches nothing | low |
| VULN005 | scanner reported a package that is not in the SBOM | medium |
| SIG001 | image signature does not verify under the key | critical |
| SIG002 | signed payload is for another image digest | critical |
| SIG003 | signed payload is for another repository (`--reference`) | high |
| SIG004 | signed payload is not a cosign simple signing document | critical |
| ATT001 | no DSSE signature verifies under the key | critical |
| ATT002 | attestation subject does not include the image digest | critical |
| ATT003 | wrong predicate type, or predicate is not a supported SBOM | high |
| ATT004 | envelope or in-toto statement is malformed | critical |
| GATE001 | policy requires a signature, none given | critical |
| GATE002 | policy requires an SBOM attestation, none given | critical |

Inputs:

- SBOMs: CycloneDX JSON 1.4, 1.5 and 1.6 (both forms of `metadata.tools`,
  nested components), SPDX JSON 2.3 (purls from `externalRefs`, the
  described package taken as the subject).
- Vulnerabilities: Trivy JSON, Grype JSON, and the `vulnerabilities` section
  of a CycloneDX document, either embedded in an SBOM or as a standalone VEX
  file. Several reports can be given; the same id on the same package is
  counted once.
- Signatures: cosign simple signing payload plus base64 signature, DSSE
  envelopes as JSON or JSON lines (what `cosign download attestation` and
  `cosign verify-attestation` print).

## Usage

```
go install github.com/bhassan89/sbom-attestation-gate/cmd/sbom-gate@latest

# policy checks only: SBOM plus any number of scans and VEX files
sbom-gate check --policy policy.yaml --sbom sbom.cdx.json \
  --vulns trivy.json --vulns grype.json --vulns vex.cdx.json

# image signature
sbom-gate verify-sig --key cosign.pub --digest sha256:4a3c... \
  --payload payload.json --signature payload.sig [--reference ghcr.io/example/ledger]

# SBOM attestation; --predicate-out writes the verified SBOM for other tools
sbom-gate verify-attestation --key cosign.pub --digest sha256:4a3c... \
  --attestation attestation.jsonl --predicate-out sbom.cdx.json

# everything; the SBOM comes from the verified attestation
sbom-gate gate --policy policy.yaml --key cosign.pub --digest sha256:4a3c... \
  --payload payload.json --signature payload.sig \
  --attestation attestation.jsonl --vulns trivy.json
```

Getting the inputs out of a registry with cosign:

```
cosign download signature ghcr.io/example/ledger@sha256:4a3c... | head -n1 > sig.json
jq -r .Payload sig.json | base64 -d > payload.json
jq -r .Base64Signature sig.json > payload.sig
cosign download attestation --predicate-type https://cyclonedx.org/bom \
  ghcr.io/example/ledger@sha256:4a3c... > attestation.jsonl
```

All subcommands take `-o table|json|sarif`, `--fail-on low|medium|high|critical`
(default `high`) and `--now` to evaluate ages and expiry dates as of a fixed
day, which the golden tests use.

Exit codes: `0` passed, `1` an input could not be read or parsed, `2` usage
error, `3` a finding at or above `--fail-on`.

## Policy

```yaml
vulnerabilities:
  maxCritical: 0          # unset means no limit
  maxHigh: 2
  ignoreUnfixed: false    # true: vulnerabilities with no fixed version do not count
  allowlist:
    - id: CVE-2023-44487  # matches the id or an alias (GHSA ids from Grype)
      package: golang.org/x/net   # optional: package name or purl
      expires: 2026-09-30         # required; valid through the end of that day, UTC
      reason: rapid reset mitigated at the ingress, upgrade tracked in PAY-412
licenses:
  banned: [AGPL-3.0-only, AGPL-3.0-or-later, SSPL-1.0, GPL-3.0-only]
sbom:
  requiredFields: [version, purl, licenses, timestamp]   # also: supplier
  maxAge: 30d             # or a Go duration, 720h
gate:
  requireSignature: true
  requireAttestation: true
```

Unknown keys are an error, so a typo such as `maxCriticals` does not silently
turn a limit off.

## Example

```
$ sbom-gate check --policy testdata/policy/strict.yaml --sbom testdata/sbom/cyclonedx-1.5.json \
    --vulns testdata/vulns/trivy.json --vulns testdata/vulns/grype.json --vulns testdata/vulns/vex.cdx.json
SEVERITY  RULE     TARGET                                                                MESSAGE
critical  VULN001  pkg:golang/stdlib@1.21.3                                              CVE-2024-24790 (fixed in 1.21.11, 1.22.4); 1 critical vulnerability, policy allows 0
high      LIC001   pkg:npm/%40acme/report-render@2.4.0                                   banned license AGPL-3.0-only in "AGPL-3.0-only"
high      VULN002  pkg:deb/debian/libc6@2.36-9+deb12u3?arch=arm64&distro=debian-12       CVE-2024-2961 (fixed in 2.36-9+deb12u7); 3 high vulnerabilities, policy allows 2
high      VULN002  pkg:deb/debian/openssl@3.0.11-1~deb12u1                               CVE-2024-6119 (no fix available); 3 high vulnerabilities, policy allows 2
high      VULN002  pkg:golang/golang.org/x/net@v0.17.0                                   CVE-2023-39325 (fixed in 0.17.0); 3 high vulnerabilities, policy allows 2
medium    SBOM001  /usr/local/bin/healthcheck                                            missing version, purl, licenses
medium    VULN003  CVE-2023-39325                                                        allowlist entry expired on 2026-06-30 (same mitigation as CVE-2023-44487)
medium    VULN005  pkg:deb/debian/tar@1.34+dfsg-1.2+deb12u1?arch=arm64&distro=debian-12  CVE-2005-2541 reported on a package that is not in the SBOM
low       VULN004  CVE-2022-27664                                                        allowlist entry matches no reported vulnerability
FAIL: 9 finding(s), fail-on high
```

What happened to the rest of the scan: CVE-2023-5363 on openssl and
CVE-2024-45337 on x/crypto are marked `not_affected` and `false_positive` in
the VEX file; CVE-2023-44487 is allowlisted (Trivy reports it under the CVE,
Grype under GHSA-qppj-fm5r-hxr3 with the CVE as related, and the entry covers
both); CVE-2024-24790 came from both scanners and is counted once. The
mongo-driver component is `SSPL-1.0 OR Apache-2.0` and passes, because
Apache-2.0 is an acceptable choice.

A signature copied from another image:

```
$ sbom-gate gate --policy testdata/policy/strict.yaml --key testdata/cosign/cosign.pub \
    --digest sha256:9f86d0... --payload testdata/cosign/payload-ledger-tampered.json \
    --signature testdata/cosign/payload-ledger.sig --attestation testdata/cosign/attestation-ledger.jsonl
critical  ATT002  sha256:9f86d0...  attestation subject does not include the image digest: want sha256:9f86d0..., statement has sha256:4a3c7e...
critical  SIG001  sha256:9f86d0...  signature does not verify
FAIL: 2 finding(s), fail-on high
```

`-o sarif` sets `security-severity` on each rule so GitHub code scanning
sorts alerts:

```yaml
- run: sbom-gate gate ... -o sarif > gate.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: gate.sarif
```

A full release workflow (build, syft, cosign sign and attest, trivy, grype,
gate, SARIF upload) is in `examples/github-actions/supply-chain-gate.yml`.

## Admission control

`deploy/kyverno/verify-sbom-attestation.yaml` verifies at pod admission that
images from `ghcr.io/example/*` are signed by the release key and carry a
CycloneDX attestation signed by the same key, rewrites tags to digests, and
checks the attested SBOM for banned license ids, age under 30 days and a
non-empty component list.

The two layers do different jobs. CI has the scan results, the VEX files and
time to run; the webhook only has what is attached to the image and a
timeout. The webhook catches images that never went through CI. It does not
check CVE counts, and its license check only sees `license.id`, not
expressions.

## Test fixtures

`testdata/cosign/` is generated by `go generate ./internal/cosign`, which runs
`hack/genfixtures`. It creates a fresh P-256 key pair, signs simple signing
payloads for two images, wraps the SBOMs from `testdata/sbom/` in in-toto
statements and signs them as DSSE envelopes, and writes only the public keys.
The private key is never written, so nothing in the repository can sign.
Golden outputs in `testdata/golden/` do not contain signatures and stay the
same after regenerating. The Kyverno policy embeds the public key; a test
fails until it is updated with the new one.

```
go test ./...                      # unit and golden tests
go test ./cmd/sbom-gate -update    # rewrite golden files, then review the diff
```

## Design notes

- Signature first, parse second. The payload and the in-toto statement are
  only decoded after the signature over their exact bytes verifies, and the
  SBOM used in `gate` is the attested predicate, never a separate file.
- Only the standard library does crypto: `crypto/ecdsa.VerifyASN1` over a
  SHA-256 digest of the payload (simple signing) or of the PAE encoding
  (DSSE). That is all key-based cosign verification needs, and it keeps the
  sigstore dependency tree out of a security gate.
- A file holding several envelopes passes if one of them passes every check.
  cosign attaches a new attestation on each `cosign attest`, so old ones for
  the same digest are normal.
- Verification failures are findings, not errors. Exit code 1 is reserved
  for inputs that cannot be read, so CI can tell "the image is bad" from "the
  job is broken".
- All findings of a severity are reported when the limit is exceeded, not
  just the ones past it, because which one is "over" only depends on sort
  order.
- License expressions are parsed. `MIT OR SSPL-1.0` is fine when SSPL is
  banned; `MIT AND SSPL-1.0` is not. Several license entries on one
  CycloneDX component are treated as all applying.
- purl qualifiers (`?arch=...&distro=...`) are ignored when matching scanner
  output, VEX statements and SBOM components. Trivy, Grype and syft disagree
  on them for the same package.
- One dependency, `gopkg.in/yaml.v3`, for the policy file.

## Limitations

- Key-based signatures only, ECDSA P-256. Keyless signatures (Fulcio
  certificate chains, OIDC identity checks), Rekor inclusion proofs and
  signed timestamps are not verified. Use `cosign verify` for those, or the
  Kyverno policy with `keyless` attestors.
- The gate does not talk to a registry. Signatures and attestations have to
  be downloaded first (`cosign download`), and the gate trusts that
  `--digest` is the digest that will be deployed.
- Vulnerability counting trusts the scanners. Severities are taken as
  reported (the highest when two scanners disagree); CVSS vectors and EPSS
  are not used.
- VEX support is the CycloneDX `analysis.state` field. OpenVEX and CSAF are
  not read. A VEX statement applies to the same id or alias on the same
  package, or everywhere when it names no package.
- SPDX 2.3 JSON only: no tag-value, no SPDX 3.0. CycloneDX XML is not read.
- License ids are compared as written; `GPL-3.0` and `GPL-3.0-only` are
  different strings. Free-text license names only match a banned entry with
  the same text.
- The Kyverno policy is an example and is not run against a cluster in CI.
