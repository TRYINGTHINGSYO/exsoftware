# ExSoftware v0.6.0 security limitations

## What the release verification covered

The v0.6.0 beta ZIP is unsigned and lacks independent build attestation. Use an independently isolated environment when network separation is required.

**Current ZIP.** Source `834b246999cb185e650adb9ce91ce237dd9e3b0c`, SHA-256 `4b915c4db39e9f41afac17d47b95f9d27ec6b12a41cbf476a89da3713d1aaf22`. Both standard-user smoke tests passed. The 52 captured workers matched their process audits. The controlled run aborted on firewall event 4957 for a Windows default rule. Both guests also timed out waiting for the network preflight marker. There is no completed current-build cross-guest verdict. Only the Windows workspace ACL helper changed. Differential review found no material effect on network containment for launched workers. The runtime reported **degraded**.

**Previous ZIP only.** The tested Windows x64 ZIP was built from `8470917cade78b99cdf0bce779caee6bd315a0e0` and has SHA-256 `37e59595ce673e493fa3e4dfe858d261a6366a68a69b25415518661a9d98b25e`. It is unsigned.

On 8470917, both Windows 11 Hyper-V guests passed portable smoke tests as standard users. The tests observed AppContainer and Job Object assignment, filesystem denial, and child-process denial. The WFP matrix passed all 16 combinations of guest direction, IPv4 or IPv6, TCP or UDP, and containment on the sending or receiving side. Eight preflight controls and all 32 matrix positive controls delivered. No contained test payload was received, and each case had a matching WFP drop attributed to AppContainer isolation. Worker records were checked against Windows process-creation audit events.

The matrix covers the tested Windows configuration, guest identities, runtime, firewall rules, interfaces, endpoints, and protocols on a dedicated private Hyper-V switch. Different Windows versions, policy changes, loopback exemptions, VPNs, and other network configurations are outside that evidence.

## Runtime reporting

The Windows runtime network self-check reported `degraded` during both smoke tests. `exsoftware security-status` evaluates live local probes from the current environment and needs complete, interpretable TCP and UDP evidence before reporting `enforced`. Successful bind or send calls can occur without usable communication. The cross-guest WFP results do not change the runtime state.

On Linux, parser workers require the supported x86-64 seccomp policy and Landlock ABI 3 or later. The filesystem policy needs read access to selected interpreter and system paths. Native macOS containment is outside this release's verification scope.

Static analysis helps explain what was observed in a file and where parser coverage was limited. It does not determine whether a file is safe to execute. Authenticode inspection reports embedded digest and CMS evidence. Windows trust-chain validation, catalog signatures, and revocation are outside its coverage. [Security model](SECURITY_MODEL.md) · [Private vulnerability reporting](../SECURITY.md)
