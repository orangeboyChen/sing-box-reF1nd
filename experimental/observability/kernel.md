conntrack defaults to false. Enabling it exposes full tuples to clients admitted by the existing management API independently of expose_sensitive, which continues to govern proxy fields.
Enable experimental.observability with enabled and conntrack
both true on Linux. conntrack_interval defaults to 5s (2s–1m). Configured secrets remain required. With an empty secret, every client that can reach the management API can read these details. GET /observability/v1/capabilities
reports kernel.enabled, available (successful read), allowed and intervalSeconds.
GET /observability/v1/kernel returns the latest shared sample (see testdata/kernel.json)
or 503 if inaccessible. Only /proc/net/nf_conntrack in the service network
namespace is read. At most 8192 lines and 512 valid TCP/UDP rows per sample.
Tuple differences indicate address or port translation. Original/reply describe
kernel tuple order. LAN direction is unknown. Counts are decimal strings or null.
Rates use consecutive byte samples and are null on missing data or decreases.
Reuse of identical tuples between samples may go undetected. These totals
are independent of proxy accounting.
