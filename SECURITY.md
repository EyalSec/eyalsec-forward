# Security

Please report a security problem in this forwarder, or in EyalSec itself, to **security@eyalsec.com** rather than in a public issue. We will reply to confirm we have it and keep you updated until it is fixed. The EyalSec security page is at <https://eyalsec.com/security>.

What the forwarder does with secrets:

- The EyalSec API key is read from `EYALSEC_API_KEY` (or from a file or variable the config points at) and is sent only to your EyalSec address, over HTTPS. A read-only key is enough.
- Sink credentials (API keys, tokens, DSNs, signing secrets) are sent only to the destination they belong to.
- Every secret is masked in log lines, error messages and `--dry-run` output.
- The state file holds event ids and times only, and is written with mode 0600.
- `eyalsec-forward receive` checks the HMAC-SHA256 signature of every request, in constant time, before reading the body as events.
