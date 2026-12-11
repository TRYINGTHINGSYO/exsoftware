# Loopback HTTP API

Start with `exsoftware serve --no-open --port 8745`. The fragment of the printed private link is a bearer credential. Send it in the Authorization header. Keep it out of version control, screen captures and shared shell history. Restart the server for a fresh generated credential unless `EXSOFTWARE_TOKEN` is set.

| Method and path | Request | Result |
| --- | --- | --- |
| GET /api/health | No token required | Engine identity and static-only mode |
| GET /api/security-status | Bearer | Local containment probes |
| POST /api/analyze | Bearer and multipart `file` | Inspection JSON schema 1 |
| POST /api/compare | Bearer and multipart `before` and `after` | Comparison JSON schema 1 |
| POST /api/analyze-path | Bearer | 410 Gone. Use the local CLI for paths. |

The service accepts loopback peers and authorities. Browser requests must be same origin. Run without a forwarding proxy. Each multipart file has a default 64 MiB ceiling. The `max_bytes` query parameter lowers it. The server returns 413 for oversized uploads, 400 for malformed uploads, 401 for missing credentials, 403 for disallowed origins or peers, and 429 while another analysis is running.

```sh
curl -H "Authorization: Bearer $EXSOFTWARE_SESSION" -F file=@examples/after.py http://127.0.0.1:8745/api/analyze
curl -H "Authorization: Bearer $EXSOFTWARE_SESSION" -F before=@examples/before.py -F after=@examples/after.py http://127.0.0.1:8745/api/compare
```

A report can contain failed or skipped analysis even when HTTP succeeds. Inspect per-run status, report limits and comparison gaps. Comparison groups describe differences in recorded values. A value missing from one side can reflect sampling or lack of coverage. Inferences describe capabilities suggested by static rules and evidence.
