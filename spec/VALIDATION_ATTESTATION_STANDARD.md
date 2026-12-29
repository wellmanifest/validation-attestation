# Wellmanifest Validation Attestation Standard

Version `0.1.0-dev` defines the machine approval evidence required for a
protected autonomous publication. The key words MUST, MUST NOT, REQUIRED,
SHOULD and MAY are normative.

## 1. Purpose

A validation attestation states that an independent validator evaluated one
exact candidate under one exact policy and profile. It MAY replace repeated
human pull-request approval inside a current bounded autonomy grant. It MUST
NOT broaden that grant or authorize a different candidate.

## 2. Exact subject

An approval MUST bind all of:

- repository and pull-request number;
- candidate `headSha` and evaluated `baseSha`;
- ticket and correlation ID;
- implementer and intended publisher principals;
- grant, policy, profile and change digests.

A changed head, rebased base, changed validation profile, changed policy or
different ticket invalidates the attestation. Branch names and review prose are
not exact subject identity.

## 3. Independence

The attestation issuer MUST differ from the implementer and publisher. The
protected verifier MUST differ from the issuer and publisher. Independence is
proven through separately controlled principals and credentials, not model
diversity or role labels.

A validator MUST NOT attest changes to its own protected workflow, issuer
allowlist or verification policy unless a different validator authority is
selected by protected policy.

## 4. Checks and decision

Every required check MUST bind its command/profile digest, conclusion,
completion time and evidence digest. `approved` requires every declared check
to succeed. A skipped, missing, neutral, stale or model-only check is not a
success.

LLM findings MAY be recorded only as explicitly advisory evidence. They MUST
NOT create approval, suppress deterministic findings or satisfy a required
check.

### 4.1 Which run proves a check

`src/check_runs.py` implements these rules.

- The inventory of required checks MUST be read from the protected base commit, never from
  the candidate. A check is identified by its name, app and workflow file. A name alone is
  not enough.
- Runs MUST be collected by the protected verifier with its own credentials and MUST include
  every page. A list supplied by the candidate or its implementer is not evidence.
- A run counts only for the exact `headSha` and `baseSha` and only when it started and
  finished strictly before the merge (`startedAt < cutoff` and `completedAt < cutoff`). A
  run with `completedAt < startedAt` is rejected as invalid chronology; a run completing at
  the exact cutoff instant (`completedAt == cutoff`) is treated as `pending`. Zero-duration
  runs (`completedAt == startedAt`, observed on `skipped` runs) remain valid timestamps.
  The phase follows from the times of the run, not from its label. The base of a run MUST
  be recorded before the merge, because the host may stop reporting it afterwards.
- The newest finished run decides. A `skipped` run checked nothing: it neither satisfies a
  check nor replaces an earlier failure. A later successful run of the same check does.
- A digest of this snapshot MAY be the `evidenceDigest` of a check.

A benchmark result MAY be cited only as advisory evidence. It MUST NOT satisfy a required
check, support an approval or widen a grant. The attestation covers one publication and says
nothing about whether a hypothesis is true.

## 5. Signature, validity and replay

An attestation MUST be signed by an allowlisted issuer and verified at a
protected boundary. Verification MUST cover signature validity, issuer trust
and resolution of the exact subject. The approval MUST have a short validity
interval, a random nonce, an exact audience and `singleUse=true`.

The publisher MUST atomically consume the nonce. A used, expired, unknown or
wrong-audience attestation MUST fail closed.

## 6. Publication and read-back

Immediately before publication, the publisher MUST resolve current repository,
PR, head, base, ticket, grant, policy and profile state and compare them with
the attestation. Publication is a separate receipt. Merge is not proof of the
intended effect; ticket closure requires subsequent read-back/EQL evidence.

### 6.1 Pre-publication gate and read-back verification

`src/publication_readback.py` implements the deterministic checks for section 6:

- **Pre-publication gate** (`wellmanifest.validation/live-state/v1` ->
  `wellmanifest.validation/pre-publication-decision/v1`): binds all ten
  non-principal subject fields against resolved live state, checks exact
  audience and single-use nonce consumption, requires `outcome == "approved"`,
  optionally verifies stage principal alignment against a
  `wellmanifest.validation/profile/v1` document (`attest`, `verify`, `publish`),
  evaluates required check runs via `src/check_runs.py` as of `observedAt`, and
  confirms every required check appears as `success` in the attestation before
  `observedAt`. A passing decision returns `mergeProvesEffect: false` and
  `requiresReadback: true`.
- **Publication read-back** (`wellmanifest.validation/publication-receipt/v1`
  -> `wellmanifest.validation/publication-readback/v1`): binds the receipt to
  the attestation subject, `attestationId`, `consumedNonce`, and merge
  chronology (`issuedAt <= mergedAt < expiresAt` and `verifiedAt <= mergedAt`).
  It distinguishes `autonomous-validator-proof` (requiring an approved
  attestation, matching publisher, `validator-app`/`publisher` merge actor, and
  independence from the implementer) from `manual-owner-override` (never
  reported as autonomous Validator proof). Optional post-merge check-run audits
  re-evaluate runs as of `mergedAt` so later `skipped` runs cannot mask
  pre-merge failures.
- **Effect read-back separation**: `mergeVerified` does not establish the
  intended effect. `effectVerified` and `closureReady` become `true` only when
  a separate `effectReadback` with `status == "verified"`,
  `observedAt >= mergedAt`, and an observer distinct from the implementer is
  present.

## 7. Ownership

Wellmanifest owns this contract. Subactor owns Validator Apps, protected
verification, nonce storage and publication. Semcod validators MAY generate
evidence, but their model judgments remain advisory.
