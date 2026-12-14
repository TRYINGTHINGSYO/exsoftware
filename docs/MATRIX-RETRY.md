# Controlled 834b246 retry

The archived guest smoke times were 22:43:32 and 22:43:34 UTC. Security event 4957
at 22:44:56 involved the PrivateNetwork Inbound Default Rule (Remote Addresses).
The preflight marker scheduled 23:09:29 was too late for either seven-minute wait.
The evidence does not identify the source of the host stall. Never exempt default rules.

On a trusted, authorized Hyper-V host, copy the original private controller directory to a new
location, retaining the exact signed-off inputs. Generate a new sibling controller with
python tests/security/prepare_matrix.py ORIGINAL.ps1 RETRY.ps1 and run
tests/security/check_matrix.ps1 -Controller RETRY.ps1 in PowerShell. Inspect the diff.
The generator requires the archived controller hash and refuses overwrite.
Keep the controller, guest logs, identities and evidence private.

Check guest clock agreement, stable private network configuration and policy health before launch.
Use the new controller's -PreflightOnly mode first. Stop on recurring 4957 and investigate the guest
policy with its administrator. Never reset audit history, open extra ports or relax isolation to pass.
Start a fresh run from a clean baseline with the unchanged ZIP and both standard-user sessions.
Reject cancellation, late starts, incomplete process correlation, missing controls or policy drift.
Require independent review of both directions, both address families and all WFP records for this
exact hash. Keep degraded status until that review succeeds. Offline replay cannot clear this gate.
