# Network containment and release readiness

> **v0.6.0 beta** — See [the current distribution review](BETA_DISTRIBUTION.md). The historical holds and earlier package hashes below describe development snapshots.

> This page records development-preview validation. See [v0.6.0 security limitations](SECURITY_LIMITATIONS.md) for the current smoke tests and the previous build’s cross-guest WFP evidence.

See [Windows binary distribution gates](WINDOWS_DISTRIBUTION.md) for the current native redistribution and lab status.

**The portable preview was held at this stage.** See the [development preview preflight](DEVELOPMENT_PREVIEW.md) for the current preview scope and regression results. The rebuilt Windows ZIP is suitable for local QA. The Windows Filtering Platform (WFP) lab confirmed both directions of UDP denial over IPv4 and IPv6 within one Windows guest, including traffic addressed outside the standard loopback ranges. A test across separate machines on a private virtual switch remains open. The shipped application continues to report degraded network containment when its own observations cannot establish denial.

## Redesigned portable candidate

The latest local QA ZIP passed SHA-256 and UI asset verification, inspection, comparison, and live filesystem and child-process denial under the login in an offline Windows Sandbox. The runtime still reported degraded network restriction. See the [development preview validation record](DEVELOPMENT_PREVIEW.md) for the exact archive and scope.

## Verified Windows UDP matrix

The test guest ran Windows build 10.0.26100.9974 with Sandbox networking disabled and no default route or connected external adapter. To test non-loopback addresses without a LAN, the guest used IPv4 benchmark address `198.18.0.1/32` and private IPv6 address `fd7f:6578:736f::1/128` on its software loopback interface.

- **IPv4 and IPv6 loopback.** Both parent-to-worker and worker-to-parent cases passed.
- **IPv4 and IPv6 non-loopback addresses.** Both directions passed to the two guest-local aliases. The route stayed inside one Windows networking stack. The WFP filter origin was still AppContainer Loopback.
- **Controls.** Two ordinary-child controls per case bracketed each contained attempt. Each control received its unique positive token and an unrelated token. Each positive flow had a matching WFP permit. The program and its trusted test children used the same socket code. Source ports were distinct so controls did not reuse a contained flow.
- **Independent evidence.** All eight contained sends were accepted by Winsock and had WFP event 5156 at the sender. The receiver recorded zero matching datagrams. On all eight flows the auditor matched receive-side WFP events 5157 and 5152 to protocol, IP addresses, source and destination ports, PIDs and a bounded timestamp window. The filter origin was AppContainer Loopback. The collector rejects missing matrix cells, failed controls and unmatched audit evidence. [Microsoft WFP audit reference](https://learn.microsoft.com/en-us/windows/win32/fwp/auditing-and-logging).

These results confirm denial on both families through both tested guest-local routes. A separate host-to-guest or guest-to-guest private-switch test was unavailable. The host account could neither enumerate Hyper-V guests nor inspect its switches. Windows Sandbox networking stayed disabled. In a lab with a private switch, use two guests with fixed IPv4 and IPv6 test addresses, no gateway or uplink, and a receiver on the other guest. Repeat the positive controls, correlate the flows with WFP on Windows and with packet receipts at the peer, and keep this gate open whenever evidence is incomplete.

## Runtime verification without administrator privileges

An ordinary host token had `IsUserAnAdmin=false`. It could open a WFP session, but both `FwpmNetEventCreateEnumHandle0` and `FwpmNetEventSubscribe0` returned `ERROR_ACCESS_DENIED (5)`. A Security-log read was denied as well. The default logged-in Sandbox account had administrative privileges and all three operations were available there. The standard-token host also completed the four loopback probe cases with all controls passing and no worker datagram delivered. No independent audit records were available to that host token. An attempt to start a separate standard account in the guest did not launch the probe, so the ordinary-user access result comes from the host. This is a permission distinction. Opening a BFE session does not grant permission to read events. [Microsoft WFP access control](https://learn.microsoft.com/en-us/windows/win32/fwp/access-control).

The non-admin application can verify that it launched a worker with the expected AppContainer and can prove delivery by observing a matching datagram. It can also report a genuine access-denied send with valid controls. A successful send and an empty receive window alone remain inconclusive. Independent runtime drop attribution is not generally available under default unelevated permissions. A separately authorized auditor can supply evidence in a controlled environment. No event-log rights, WFP ACLs, firewall rules, loopback exemptions, or shipped containment settings were changed.

## Earlier regression and portable build evidence

- Windows 11 Pro with Python 3.14.4. **356 passed, 18 skipped** in 216.41 s. The unaudited full-network assertion stayed skipped because the standalone report remains degraded. A symlink test lacked the Windows privilege it requires. Other skips were platform-specific.
- Ubuntu 24.04 under WSL2 with Python 3.12.3. **362 passed, 12 skipped** in 48.23 s. The suite emitted one existing Starlette TestClient deprecation warning. Native Linux and macOS are still separate support gates.
- The unsigned Windows x64 bundle rebuilt to the same SHA-256 as the previous audited candidate. The digest was verified inside the clean guest, where no Python executable was available on PATH. Portable inspection, comparison, and live filesystem and child-process denial passed. First report took **3.21 s** after extraction. SHA-256 `3ab785d7cd2d49fc46acdf29e3995ada8e359dee0f42308dbe18d6fff44df84f`.
- Only lab verification scripts and documentation changed. The portable app, containment policy and prior tests are unchanged. Raw evidence was retained privately, including the WFP matrix, portable smoke log, and OS test logs.

## Remaining release gates

- **Network claims.** Complete the private-switch test for routed peer traffic. Retain degraded runtime status when independent evidence is unavailable. The audited result applies to the tested Windows build and WFP policy. Other Windows builds and user-managed firewall or exemption settings remain outside scope.
- **Security and reliability.** The existing HTTP and worker hardening passed the current suites. Confirm aggregate request and analysis deadlines, parent memory and temporary storage under load, and interruption cleanup. Sustained parser fuzzing and malformed-file benchmarks remain open.
- **Compatibility and product quality.** Run independent CI on supported Windows versions and native Linux and macOS before claiming those platforms. Expand binary comparison accuracy fixtures and finish assistive technology testing. The earlier browser and performance results in the handoff remain limited to their documented scope.
- **Distribution.** The Windows ZIP is locally reproducible and has a manual packaging workflow. Hosted workflow results, independent build verification, provenance and signing are still due. The Windows dependency lock is unchanged from the previous advisory check. Review bundled notices and current vulnerabilities before release and obtain project-license and publication approval.

## Reproduce the audited matrix

Use a disposable offline Windows Sandbox. Share only dedicated test inputs and outputs. Set the aliases on the guest's **software loopback interface**, with no default route. Confirm the interface and use the active policy store.

```powershell
$loop = Get-NetIPInterface -AddressFamily IPv4 | Where-Object InterfaceAlias -like 'Loopback Pseudo-Interface*'
if (@($loop).Count -ne 1 -or (Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue)) {
    throw 'Expected one software loopback interface and no default route'
}
New-NetIPAddress -InterfaceIndex $loop.InterfaceIndex -IPAddress '198.18.0.1' -PrefixLength 32 -PolicyStore ActiveStore
New-NetIPAddress -InterfaceIndex $loop.InterfaceIndex -IPAddress 'fd7f:6578:736f::1' -PrefixLength 128 -PolicyStore ActiveStore
```

 Set WFP auditing as guest System using the [existing audit setup](WINDOWS_UDP.md). Run the matrix under the chosen interactive account with the extracted runtime.

```powershell
$python = 'C:\Packet QA\ExSoftware\runtime\python.exe'
& $python -I C:\Input\windows_udp_matrix.py --guest-local --output C:\Results\matrix.json
if ($LASTEXITCODE) { throw 'UDP matrix controls failed or a contained datagram arrived' }
# Run the collector separately with Security-log read access in the guest.
& C:\Input\windows_udp_matrix_audit.ps1 -Matrix C:\Results\matrix.json -OutputFile C:\Results\matrix-wfp.json -RequireGuestLocal -RequireDropEvidence
```

Use `tests/security/windows_wfp_access.py` from an ordinary Windows login to check direct WFP access without reading actual audit records. Stop the disposable guest after collecting results. For the previous UDP experiment, see [Windows UDP verification](WINDOWS_UDP.md). See [the source preview](DEVELOPMENT_PREVIEW.md) for current product validation.
