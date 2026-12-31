# DNSSEC Quick Check

[Open the validator](https://sidankkirsten.github.io/dns-doctor/) · [Browse the deployed source](https://github.com/sidankkirsten/dns-doctor/tree/dnssec-visual)

DNSSEC Quick Check shows where a domain’s chain of trust holds and where it stops. Enter a public hostname, select a record type, and choose **Validate**. Select a CNAME hop or a step in the diagram to inspect the signer, key tags, and signature expiration times.

> **Looking for the current app?** The [dnssec-visual branch](https://github.com/sidankkirsten/dns-doctor/tree/dnssec-visual) contains the Python validator and web interface. The default branch contains the earlier Node.js DNS lookup tool.

## Try a trace

| Name | What to look for |
| --- | --- |
| `www.nic.cz` | Follow a signed A record from the root to the host. |
| `dnssec-failed.org` | See why a resolver returns SERVFAIL and inspect the failing delegation. |
| `www.gov.uk` | Switch between the alias and its target to compare their trust paths. |

These are live lookups. Records and results can change.

## How to read the results

The first result shows Google Public DNS’s response code and Authenticated Data (AD) flag. An unset AD flag alone does not establish a DNSSEC failure.

The Python service then requests DNS data over HTTPS with resolver validation disabled and verifies the evidence itself. Starting with the bundled [IANA root trust anchors](https://www.iana.org/dnssec/files), it checks signed DS records, matches their digests to child DNSKEYs, and verifies RRSIGs. It also checks NSEC and NSEC3 proofs for missing names, missing record types, and wildcard expansion.

- **Verified** means the selected answer or denial has a valid signature path.
- **Break** identifies the first failed check, such as a DS digest mismatch.
- **Insecure** means the chain cannot establish trust across a delegation. An unsigned delegation or NSEC3 opt-out can produce this result.
- **Inconclusive** means evidence was missing, unsupported, or beyond a validation limit.

## Run the validator locally

Use Python 3.11 or newer. From a fresh checkout on macOS or Linux:

```sh
git clone --branch dnssec-visual https://github.com/sidankkirsten/dns-doctor.git
cd dns-doctor
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest
gunicorn --bind 127.0.0.1:8000 --workers 1 --threads 6 --timeout 60 app:application
```

The published interface points to Render. To test your local backend directly, open [the local health check](http://127.0.0.1:8000/healthz) or [a local A-record trace](http://127.0.0.1:8000/trace?zone=www.nic.cz&type=A). To use the interface with the local backend, replace the Render URL prefix in the fetch call in `index.html` with an empty string in your local copy, then open [localhost](http://127.0.0.1:8000/).

## Hosting and limits

GitHub Pages serves the interface. Render runs the Python service. After inactivity, the first check can take about a minute while the service starts. Only enter public DNS names. Queries go to Google Public DNS, and hosting logs may include those names.

Each trace allows up to eight CNAME hops and 64 lookups. The service stops starting new queries after 35 seconds. The tool is intended for troubleshooting and uses a single resolver’s view of DNS.

## Troubleshooting guides

- [Follow the chain of trust](https://sidankkirsten.github.io/dns-doctor/dnssec-chain.html)
- [Diagnose a DS and DNSKEY mismatch](https://sidankkirsten.github.io/dns-doctor/ds-dnskey-mismatch.html)
- [Investigate SERVFAIL](https://sidankkirsten.github.io/dns-doctor/dnssec-servfail.html)
- [Check CNAME hops](https://sidankkirsten.github.io/dns-doctor/dnssec-cname.html)
- [Interpret NSEC3 opt-out](https://sidankkirsten.github.io/dns-doctor/nsec3-opt-out.html)
