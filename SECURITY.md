# Security boundary

- Offline Python standard library orchestration. No network, package install, signup, external account, phone or spend.
- All 36 upstream repositories are read-only; before/after manifests are compared.
- No real issuer, real identity, real private key, credential, account or production trust anchor is created or stored.
- Only synthetic Repo32 test credentials are copied into fixtures/synthetic/; private fixture keys are synthetic and file permissions are restricted.
- OpenSSL subprocess calls are allowlisted to signature verification and synthetic test signing, with argument arrays, temporary files and timeouts. No shell interpolation or arbitrary command input.
- The provider accepts only public-key files under the synthetic fixture directory. It cannot validate real external keys in this build.
- Issuer registry signatures, CRL and OCSP signatures are cryptographically verified only against synthetic fixture public keys.
- Self-signed synthetic root is not an externally trusted root.
- Delegation must narrow scope; depth is limited to 8; cycles, missing parents, expired issuers/keys, bad supersession and signature mismatch fail closed.
- CRL freshness is limited to 3600 seconds; OCSP freshness is limited to 300 seconds; nonce mismatch and replayed response IDs fail closed.
- Unknown/missing/stale revocation evidence is NOT_VERIFIED, never GOOD.
- Revocation effective time at or before now is REVOKED; future-effective revocation is conservatively blocked.
- Receipts bind issuer fingerprint, Repo35 authority reference and revocation evidence reference in a SHA-256 chain.
- No PII is stored. No names, emails, phone, addresses, identity documents, biometrics, credentials or secrets.
- Live state: 0 issuers, 0 revocation receipts, authority NOT_VERIFIED, ceremony NO-GO unchanged, production BLOCKED_L0.
- Synthetic simulation has no production or ceremony effect.
- No deployment, production execution, release, GitHub, commit, push or publish.
