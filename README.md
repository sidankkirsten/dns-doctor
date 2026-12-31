# DNS Doctor · DNSSEC chain validator

[Open DNSSEC Quick Check](https://sidankkirsten.github.io/dns-doctor/)

Check a public hostname, then select an alias or validation step to inspect its signer and evidence. Google Public DNS supplies the quick AD result and DNS-over-HTTPS data. The server independently checks signatures and delegation digests from the bundled IANA trust anchors. Refresh anchors.xml from https://data.iana.org/root-anchors/ before trust-anchor changes.

## Python service
From this directory, install requirements with pip install -r requirements.txt, run python -m unittest, then start gunicorn --workers 1 --threads 6 --timeout 60 app:application. Health endpoint /healthz. No credentials or database required.

## Boundaries
Three simultaneous checks, 64 lookups per trace, eight aliases and a 35-second query admission deadline. A shared burst of 40 requests replenishes at one per second. Opt-out intervals can preclude secure answers. Unsupported or incomplete evidence may be inconclusive. This is a diagnostic aid, not a production recursive resolver. Public names can appear in hosting logs.

## Troubleshooting examples

- [How to validate a DNSSEC chain of trust](https://sidankkirsten.github.io/dns-doctor/dnssec-chain.html)
- [How to diagnose a DS and DNSKEY mismatch](https://sidankkirsten.github.io/dns-doctor/ds-dnskey-mismatch.html)
- [How to troubleshoot DNSSEC SERVFAIL](https://sidankkirsten.github.io/dns-doctor/dnssec-servfail.html)
- [How to check DNSSEC across CNAME hops](https://sidankkirsten.github.io/dns-doctor/dnssec-cname.html)
- [What NSEC3 opt-out means for DNSSEC validation](https://sidankkirsten.github.io/dns-doctor/nsec3-opt-out.html)

GitHub Pages serves the interface. The Render service handles DNS queries and signature checks. The first check can take a minute after inactivity.
