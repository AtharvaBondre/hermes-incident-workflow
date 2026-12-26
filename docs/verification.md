# Verification status

## Synthetic qualification

The generic repository's unit and fixture controls were qualified on Linux
AMD64 with Python 3.11 and 3.12 hosts, Python 3.12 pinned inside its execution
containers, Hermes Agent v1.1.1 at
source revision `4f19896848cf7d09d934ec99c12f1c2e6c7de6ec`, and Docker 29. This is the tested revision, not a claim that every build
reporting the same semantic version is equivalent.

The current release checks cover 103 controller/adapter tests and:

- controller and adapter unit tests;
- effective-policy dump output and CLI JSON parsing;
- deterministic retry, exhaustion, timeout, injection rejection, and cleanup;
- path, symlink, binary, mode, size, digest, and artifact-tampering denial;
- provider-environment scrubbing and scoped container cleanup;
- exact Hermes checkout, clean-tree, `pyproject.toml`, and `uv.lock` identity;
- per-attempt disposable Hermes profile state hygiene, allowlisted credential
  bridging, no automatic plugins or extra container mounts, fail-closed profile cleanup, and a
  separate Docker boundary for terminal isolation;
- execution-plan binding to incident, required test, and path policy;
- optional independent diagnosis with no prior diagnosis or edit plan in the
  worker request;
- fail-closed equality between the incident exact-path allowlist and the trusted
  scenario list before worker execution;
- strict `candidate_ready`, zero test exit, and exact proposal-to-host-diff path
  binding;
- repository and controller-owned verification;
- rejection of candidate clean exits, forged success output, crashes, timeouts,
  and attempts to write the supervisor completion channel;
- required trusted verifier completion for runtime delivery eligibility and
  post-run verification across fixture and Hermes providers;
- exact per-scenario changed-file policy for every verified candidate surface;
- a held-out-check retry in which visible tests pass first, bounded feedback is
  digest-linked, the second attempt uses the original baseline, candidates are
  distinct, and publication occurs only after independent acceptance;
- post-run scenario and candidate-source inference from trusted request,
  candidate, event, and Hermes artifact evidence rather than mutable control
  labels, plus an independent replay of the rejected attempt that reconstructs
  its exact bounded feedback;
- exact provider-reported usage buckets and aggregate accounting, with
  reasoning retained as an output subset and unknown cost kept `null`;
- package/home path redaction plus an allowlisted SHA-256 manifest over every
  retained terminal-state artifact;
- fail-closed availability checks for the pinned candidate image and explicit
  service-stack contracts for `--with-docker`;
- candidate-test timeout cleanup with exact container ownership checks;
- a disposable PostgreSQL 14.25, Kafka 4.3.2, and OpenSearch 3.10.1 service
  contract with fail-closed pinned-image preflight;
- clean-workspace patch reapplication and exact candidate digest;
- a required real Hermes CLI and isolated-terminal scripted-provider smoke
  gate;
- a hash-bound, expiring Trivy image-vulnerability baseline;
- fail-closed cleanup checks that require zero remaining Compose resources
  after any service run.

The service verifier requires four synthetic events, three unique event
identities, two tenant-scoped search documents, and a rejected write through
the read-only evidence role.

## Superseded 2026-09-10 maintenance check

The earlier maintenance check demonstrated fail-closed behavior for unavailable
service images, a mismatched Hermes checkout, and an out-of-date vulnerability
baseline. It made no provider call. Those historical failures are not evidence
for the current pins; the 2026-12-26 qualification below replaces their runtime
and image conclusions.

## Not yet proven

- A provider-neutral real-model qualification from a clean public clone
- Hermes v1.1.1 on macOS ARM64, and any Windows host qualification
- Durable crash recovery and concurrent-run coordination
- Signed or immutable attestations
- Live evidence or delivery connectors
- Real repository and CI parity for any external project
- Production security, privacy, cost, retention, and operational readiness

The new controls above were exercised with local synthetic fixtures and mocked
Hermes state only. This maintenance qualification made no paid provider call,
used no customer evidence, and does not establish customer or live readiness.
The real-model, provider-retention, billing, live-connector, and target-repository
claims remain unproven until separately authorized and evidenced.

## 2026-12-26 upstream review

- `./scripts/run-local.sh test` ran all 103 controller and adapter tests without
  a failure on Python 3.11 and 3.12 GitHub-hosted runners. The two-attempt
  `retry-success` scenario and its independent verification also passed there.
- Hermes Agent v1.1.1 at commit
  `4f19896848cf7d09d934ec99c12f1c2e6c7de6ec` is the current qualified external
  runtime. The previous v0.23.1 pin is affected by the published
  high-severity advisory GHSA-p22p-9ph6-gmrh. The unsigned upstream tag is not
  accepted without the exact revision and packaging hashes.
- The no-external-provider scripted sandbox smoke passed all 36 recorded
  runtime, containment, tool-surface, plugin, gateway, container, profile, and
  cleanup checks on a disposable Linux AMD64 virtual machine.
- v0.23.6 was also tried and is not qualified: with the earlier profile its
  disposable gateway did not become ready.
- Newer Hermes releases install default catalog plugins when a new home first
  starts. The controller and profile refuse this, and the smoke requires an
  empty plugin directory.
- Starting a fresh disposable home still makes Hermes install its own locked
  Python dependencies, so an attempt needs package-index access on the host.
  The gateway took 62 seconds to become ready in the qualified run.
- On a host whose accounts resolve through Google Cloud OS Login, Hermes
  commands crashed intermittently while exiting, inside a system TLS library
  loaded by that name-service module. The controller treated this as failed
  cleanup and rejected the run. Use an account in the local user database.
- The pinned PostgreSQL, Kafka, and OpenSearch service integration passed on a
  GitHub-hosted runner.
- Trivy 0.70.0 reproduced the hash-bound image-vulnerability baseline. Residual
  HIGH and CRITICAL findings remain production blockers; the synthetic-only
  exceptions expire on 2027-01-25.
- The current upstream security policy recognizes OS-level isolation as the
  containment boundary and recommends whole-process wrapping for untrusted
  surfaces. This repository's host Hermes process has not passed such a
  whole-process qualification, so real-model and untrusted-input readiness
  remain blocked.

These results are synthetic qualification only. They used no paid model
provider, customer evidence, live connector, or production system, and do not
establish customer, real-model, live, or production readiness.

Run `./scripts/run-local.sh test`, the relevant scenario, `verify`,
`python3 scripts/check-public-surface.py`, and the image-vulnerability check on
the release candidate rather than relying on this document alone.
