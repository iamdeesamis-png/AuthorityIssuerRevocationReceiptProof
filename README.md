# AuthorityIssuerRevocationReceiptProof — Repo36

## Purpose

Offline authority issuer registry, delegation, signature and revocation-evidence verification layer. It addresses Repo35's explicit limitation: Repo35 can only inspect authority/revocation references and cannot authenticate external issuer signatures or live revocation evidence.

Repo36 provides strict issuer records, root-of-authority binding, parent-signed delegation records, scope-narrowing and cycle/depth checks, key validity/rotation/supersession checks, signed CRL-style and OCSP-style evidence models, freshness/effective-time checks, an OpenSSL provider adapter following Repo32's narrow CLI pattern, and an evidence-bound receipt chain referencing Repo35 authority records.

**Exact live evaluation:** 0 issuers registered; 0 revocation receipts; authority verification NOT_VERIFIED; ceremony NO-GO unchanged; production BLOCKED_L0.

## Trust boundary

This package does not create or enroll real issuers, establish a production root of trust, store production private keys, authenticate a real authority, contact a CA/OCSP responder, or grant ceremony authorization. A synthetic signature PASS means only that the local OpenSSL provider verified a signature made with a synthetic fixture key over the exact test record.

The synthetic root is self-signed for simulation only. A self-signed root is not a trust anchor unless its fingerprint and custody are independently established through an approved real-world ceremony. Repo36 does not perform that ceremony.

## Issuer registry

AuthorityIssuerRegistry/1 records:
- issuer and public-key SHA-256 fingerprints;
- allowlisted Ed25519 or ECDSA-P256-SHA256 algorithm;
- explicit authority scope;
- parent issuer fingerprint and delegation reference;
- validity window and key validity window;
- status, supersession links and registry evidence reference;
- issuer signature envelope.

The registry root is identified by an opaque root-of-authority reference plus the root issuer fingerprint. Root signature verification in synthetic tests is self-signature only and does not establish external trust.

## Delegation policy

- A child issuer scope must be a subset of its parent's scope.
- Delegation cannot escalate privilege.
- Maximum chain depth is 8.
- Cycles and missing parents are rejected.
- The root authority must not itself be delegated.
- Parent signs the child issuer record.
- Parent issuer/key validity and status are evaluated as part of whole-registry validation.
- Key rotation requires a new key fingerprint, reciprocal supersession references and a superseded old issuer record.

## Revocation evidence

### Signed CRL-style list

SignedCRL/1 binds issuer, signing-key fingerprint, CRL number, thisUpdate/nextUpdate, revoked certificate fingerprints, reason codes, revocation time and effective time. Signature verification, issuer binding and freshness are required. A revoked or future-scheduled revocation fails closed.

Maximum CRL age: 3600 seconds.

### Signed OCSP-style response

SignedOCSPResponse/1 binds issuer, certificate fingerprint, response ID, request nonce, GOOD/REVOKED/UNKNOWN status, thisUpdate/nextUpdate, producedAt and signature. Response replay, nonce mismatch, stale/expired/future response, unknown status and revoked status fail closed.

Maximum OCSP age: 300 seconds. Response IDs must be tracked by the caller for replay protection; this library accepts a seen-response-ID set and rejects a duplicate.

### Effective time

A revocation effective at or before evaluation time is REVOKED. A future-effective revocation is conservatively blocked as REVOCATION_SCHEDULED_BLOCK; it is never treated as GOOD.

## Signature provider

cpp/provider.py follows Repo32 ProductionCryptoProviderAndTrustCeremonyEvidence/ptce/provider.py: OpenSSL CLI, argument arrays, allowlisted Ed25519/ECDSA algorithms, bounded subprocess timeout, temporary message/signature files, and explicit provider-unavailable behavior.

The adapter only accepts public-key paths inside fixtures/synthetic/. This intentionally prevents this build from accepting a real or arbitrary external key. Synthetic signing commands run only in local tests/simulation with the pre-existing synthetic test keys copied from Repo32. No real issuer key or credential is present.

## Repo35 receipt binding

Each receipt binds:
- issuer fingerprint;
- Repo35 authority evidence reference;
- revocation evidence reference;
- decision;
- evidence digest;
- prior receipt hash and sequence.

The chain stores no identity fields or raw revocation documents. Only fingerprints, opaque references, decision values and hashes are persisted. Receipt references must use the opaque-reference format.

## CLI

    python3 -m cpp initialize
    python3 -m cpp live-evaluate
    python3 -m cpp simulate
    python3 -m cpp verify-synthetic-receipts
    python3 -m cpp verify-registry INPUT.json
    python3 -m unittest discover -s tests -v
    ./ci.sh

simulate produces a synthetic issuer registry, parent-signed child delegation, Ed25519 and ECDSA verification, signed CRL/OCSP responses, and a hash-chained receipt decision. Its result is decision-record only: production_effect=NONE, ceremony_effect=NONE, production_trust=BLOCKED_L0.

## Exact in-person steps to register a real issuer (not performed)

1. Convene the owner, independent auditor and designated witness at the approved secure facility. Confirm the ceremony is authorized to consider a new issuer; Repo34's current NO-GO prohibits production registration.
2. Independently identify the issuing organization and its authorized representative using approved primary sources. Do not store names or identity documents in Repo36.
3. Inspect the root-of-authority mandate and delegation instrument in original form. Verify scope, jurisdiction, effective/expiry dates, suspension and revocation status through an independently authenticated channel.
4. Compare the issuer public-key fingerprint against a challenge signature produced under the issuer's documented key custody. Verify the challenge signature using an approved cryptographic provider and independently controlled trust anchor.
5. Verify the entire parent-signed delegation chain, scope narrowing, maximum depth, no cycles, parent status and key validity. A root trust anchor must be independently pinned; self-signature alone is insufficient.
6. Record key rotation and supersession links; verify the old key is superseded, the replacement key differs, and overlapping/expired validity is not silently accepted.
7. Obtain a newly signed CRL or nonce-bound OCSP response from the authenticated issuer endpoint through the approved external process. Check response signature, issuer binding, certificate binding, nonce, response freshness, nextUpdate, revocation reason and effective time.
8. Have a second independent reviewer repeat issuer and revocation checks using a separately authenticated channel. Neither appointee nor issuer operator may self-approve the registration.
9. Generate a receipt binding issuer fingerprint, Repo35 authority reference and revocation evidence reference. Preserve only opaque references, fingerprints and hashes in this repository.
10. Record unresolved conditions as NOT_VERIFIED and stop. No registration is effective until the separate owner/ceremony approval process explicitly authorizes it.

No real issuer registration, identity check, external lookup, key custody change or production ceremony was performed by this build.

## Live state

The live evaluator is deliberately fixed to an empty production issuer registry because no production trust anchor, approved issuer registry or authenticated revocation source is configured. It reports 0 issuers, 0 revocation receipts, authority NOT_VERIFIED, ceremony NO-GO unchanged and production BLOCKED_L0.

Run python3 run_disposable.py for temporary synthetic test keys. Historical evidence predates sanitization.
