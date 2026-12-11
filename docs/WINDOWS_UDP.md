# Windows AppContainer UDP verification

This record covers the original worker-to-parent test. See [the current release-readiness report](RELEASE_READINESS.md) for the audited bidirectional matrix, tests using guest-local aliases, and non-admin verification limits.

## Result

Windows Filtering Platform independently confirmed that the tested AppContainer blocked **worker-to-parent UDP loopback delivery** on IPv4 and IPv6. Winsock accepted each 32-byte worker send. The parent received none of the matching worker datagrams. Each trial had a successful positive control and a received, unrelated token before and after the worker attempt on the same receiver.

For each tested worker flow, WFP logged event 5156 on the sender with the worker PID. WFP then logged events 5157 and 5152 on the receiver with the same UDP source and destination tuple and the filter origin **AppContainer Loopback**. The receiver PID matched the process that sent the successful control flows. The audit log records the flow, while the probe receiver checks the randomly generated payload token. Winsock success and the sender permit event alone establish only that the send passed that stage. [Microsoft WFP audit event reference](https://learn.microsoft.com/en-us/windows/win32/fwp/auditing-and-logging).

## Final build evidence

- Three trials on the final ZIP produced six verified drops. Each IPv4 and IPv6 trial delivered both before-and-after positive controls and both unrelated controls. All six sends returned 32 bytes accepted, all six worker tokens were absent from the receivers, and all six flows had the correlated WFP drop records.
- The clean guest had no Python on PATH. The ordinary login passed the portable smoke test after extraction, including inspection, comparison, and live filesystem and child-process denial. Time to first report was 3.91 seconds after extraction.
- Focused Windows tests passed 76 with two skips. The legacy full-network assertion stayed skipped because default status was degraded. The existing symlink test was skipped because Windows denied link creation to the test account.
- Verified archive SHA-256: `3ab785d7cd2d49fc46acdf29e3995ada8e359dee0f42308dbe18d6fff44df84f`. The raw WFP records, probe reports, and focused test log were retained privately.

## Probe behavior

Each run binds fresh loopback receivers on `127.0.0.1` and `::1`. The IPv6 socket is IPv6-only. The parent sends one distinct positive token and one unrelated token immediately before launching the AppContainer probe and again after observing it. An unrelated packet may reach the socket, but only an exact worker token establishes worker delivery. The parent reports a matching receipt even if the worker report is missing or inconsistent.

The application records the worker API result separately from the matching receipt. Accepted sends with no receipt, missing attempts, failed controls, unexpected socket errors, and unexpected bind failures remain inconclusive. With working controls, an explicit access error at the send stage is interpretable as denial. Address families unsupported by the OS are marked unavailable. A false or missing result can no longer silently become denial.

The normal application runs without elevated privileges and does not depend on Security log access. Its standalone report remains degraded on a send with no receipt. The separate audited test is a reproducible environment-specific assertion, covering worker-to-parent loopback on this Windows build. It does not validate reverse UDP, non-loopback traffic, other firewall configurations, or host settings such as loopback exemptions.

## Reproduce in a disposable guest

1. Build the unsigned ZIP as described in [the packaging guide](RELEASE.md). Start Windows Sandbox with networking and clipboard sharing disabled. Map a dedicated input directory read-only and a separate results directory writable. Verify the ZIP digest and extract to the guest disk.
2. Enable only the following audit subcategories as an administrator **inside the guest**. The application and its tests run under the ordinary guest login. Keep the host and guest firewall rules unchanged.

```powershell
auditpol.exe /set /subcategory:"Filtering Platform Packet Drop" /failure:enable
auditpol.exe /set /subcategory:"Filtering Platform Connection" /success:enable /failure:enable
```

3. In the ordinary guest login, run the portable smoke test and generate three distinct status reports with the bundled interpreter. Check every exit status.

```powershell
$python = 'C:\UDP QA Final\ExSoftware\runtime\python.exe'
& $python -I 'C:\Input\smoke.py'
foreach ($trial in 1..3) {
    & $python -I -m exsoftware security-status --json > "C:\Results\udp-$trial.json"
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
```

4. As an administrator inside the guest, run the audit collector against those reports. It matches address family, addresses, ports, timestamps, protocol and the sender and receiver PIDs. The strict switch fails if any test flow lacks corroborating drop evidence.

```powershell
$reports = (Get-ChildItem 'C:\Results\udp-*.json').FullName
& 'C:\Input\windows_udp_audit.ps1' -Reports $reports -OutputFile 'C:\Results\wfp.json' -RequireDropEvidence
```

Keep raw outputs private and stop the disposable guest after testing. The same procedure works through [the Windows Sandbox CLI](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-cli) using `ExistingLogin` for application tests and `System` for guest audit setup and collection.

## Release decision

The audited IPv4 and IPv6 worker-to-parent loopback UDP check passed in the offline guest. The Windows host and the portable application's own status remain degraded when no independent WFP evidence is available. The unsigned build remains for local QA. [Remaining containment gates](RELEASE_READINESS.md).
