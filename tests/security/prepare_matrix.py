"""Generate a separate controller for the private 834b246 lab. Never edit evidence in place."""
import hashlib
from pathlib import Path
import sys

ORIGINAL = "b66bd4eb9e5ac161a5f1b3bca141303bbe1b7be2df492fc0ec181780c812c506"

GUARD = r"""
function Assert-FreshPhase($when, $now) {
    $lead = ($when - $now).TotalSeconds
    if ($lead -lt 5 -or $lead -gt 90) { throw 'Stale or unexpected phase marker. Network evidence degraded.' }
}
"""

def prepare(source, target):
    data = Path(source).read_bytes()
    if hashlib.sha256(data).hexdigest() != ORIGINAL:
        raise ValueError("Unexpected controller. Review before adapting.")
    script = data.decode("utf-8-sig").replace("\r\n", "\n")

    def change(old, new):
        nonlocal script
        if script.count(old) != 1:
            raise ValueError(old)
        script = script.replace(old, new)

    # Keep all original event filters and policy checks. A late watchdog pass
    # must never turn an expired wait into a successful barrier.
    change("if ($ready -notcontains $false) { return }", """
        if ([datetime]::UtcNow -ge $deadline) { throw "Expired barrier at $marker." }
        if ($ready.Count -eq 2 -and $ready[0] -is [bool] -and $ready[1] -is [bool] -and
            $ready[0] -and $ready[1]) { return }""")
    change("function Wait-Start($name) {", GUARD + "\nfunction Wait-Start($name) {")
    change("while (!(Test-Path -LiteralPath $marker)) {", r"""while ($true) {
        if (Test-Path -LiteralPath "$run\host-abort.txt") { throw 'Controller aborted. Network evidence degraded.' }
        if (Test-Path -LiteralPath $marker) { break }""")
    change("[DateTimeOffset]::Parse((Get-Content -Raw -LiteralPath $marker).Trim())",
           """$when = [DateTimeOffset]::Parse((Get-Content -Raw -LiteralPath $marker).Trim())
    if ([datetime]::UtcNow -ge $deadline) { throw 'Expired guest barrier.' }
    Assert-FreshPhase $when ([DateTimeOffset]::UtcNow)
    return $when""")
    change("    $prepared = $true", """    Assert-Watchdog
    $prepared = $true""")
    change("    Send-Start 'preflight-start.txt'", """    Assert-Watchdog
    foreach ($side in 'A','B') {
        $identityFile = Join-Path $out "guest-$side\\package-identity.json"
        $stamp = (Get-Content -Raw -LiteralPath $identityFile | ConvertFrom-Json).PassedUtc
        if (!$stamp) { throw 'Missing guest smoke timestamp.' }
        $age = ([DateTimeOffset]::UtcNow - [DateTimeOffset]$stamp).TotalSeconds
        if ($age -lt -5 -or $age -gt 360) { throw 'Expired smoke evidence. Network evidence degraded.' }
    }
    Send-Start 'preflight-start.txt'""")
    change("    $primaryFailure = $_", r"""    $primaryFailure = $_
    if ($prepared) {
        foreach ($side in @($sessions.Keys)) {
            try {
                Invoke-Command -Session $sessions[$side] -ScriptBlock {
                    param($run)
                    'degraded' | Set-Content -LiteralPath "$run\host-abort.txt"
                } -ArgumentList $run
            } catch { Write-Warning "QA-$side cancellation signal failed. Cleanup still required." }
        }
    }""")
    with Path(target).open("x", encoding="utf-8-sig", newline="\r\n") as output:
        output.write(script)

if __name__ == "__main__":
    prepare(*sys.argv[1:])
