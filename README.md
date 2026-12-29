# DNS Doctor
Check an exact public hostname before routing a Replit deployment. Import this ZIP in Replit and press Run. Alternatively use Node 22 and npm start on port 3000 (or PORT). No installs, database or secrets. Run npm test for offline tests.

## Demo
Try example.com for live data. For a domain you manage, expand the Replit check and paste both values from Domains. Run again with a deliberately different expected IPv4 address to see how drift is flagged without editing DNS. Check www separately. Keep the TXT for renewal. See https://docs.replit.com/features/publishing/custom-domains.

## Service design
GET /healthz checks process liveness. GET /check?name=example.com returns a timestamp and eight rows (provider, type, status, sorted values, minimum remaining TTL when available, elapsed milliseconds). Only two fixed HTTPS resolver endpoints receive requests. Redirects are disabled. The server never connects to the submitted host or returned IPs. Only ASCII hostnames with alphabetic TLDs are accepted.

Three simultaneous reports per process, eight parallel requests each, four-second abort per fetch. No waiting queue. A shared bucket starts at 12 reports and refills one every three seconds. Excess work returns 429 with Retry-After. Partial results survive provider outages. Autoscaling multiplies these limits. For public high traffic, add distributed quotas and per-client fairness at ingress. No app persistence. Hosting logs may include query names. Expected values remain client-side.

## Interpretation
Rules compare exact owner names and sorted answer sets, ignoring TTL and answer order. NXDOMAIN means the name was reported absent. No record means a successful response lacked that type at that name. TXT formatting handles common quoted strings, not every DNS escape. No alias chasing, authoritative tracing, global propagation claims, TLS probes, DNSSEC validation or AI inference. Timings measure HTTPS round trips from one server. DNS agreement alone cannot establish app availability.
