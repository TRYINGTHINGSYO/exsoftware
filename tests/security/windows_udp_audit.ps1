param(
    [Parameter(Mandatory)][string[]]$Reports,
    [Parameter(Mandatory)][string]$OutputFile,
    [switch]$RequireDropEvidence
)

# Read existing WFP events. This script does not change audit policy or firewall rules.
$ErrorActionPreference = 'Stop'
$inputs = foreach ($file in $Reports) { Get-Item -LiteralPath $file }
$start = ($inputs.CreationTime | Sort-Object | Select-Object -First 1).AddSeconds(-2)
$end = ($inputs.LastWriteTime | Sort-Object | Select-Object -Last 1).AddSeconds(2)
$events = @(Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = @(5152, 5156, 5157)
    StartTime = $start
    EndTime = $end
} -ErrorAction SilentlyContinue)
$flows = foreach ($event in $events) {
    $fields = @{}
    foreach ($field in ([xml]$event.ToXml()).Event.EventData.Data) {
        $fields[$field.Name] = $field.'#text'
    }
    if ($fields.Protocol -ne '17') { continue }
    $pidValue = $fields.ProcessId
    if ($pidValue -match '^0x[0-9a-f]+$') { $pidValue = [Convert]::ToInt64($pidValue.Substring(2), 16) }
    [pscustomobject]@{
        event_id = $event.Id
        record_id = $event.RecordId
        time_utc = $event.TimeCreated.ToUniversalTime()
        process_id = $pidValue
        source = $fields.SourceAddress
        source_port = $fields.SourcePort
        destination = $fields.DestAddress
        destination_port = $fields.DestPort
        filter_origin = $fields.FilterOrigin
        filter_id = $fields.FilterRTID
        layer = $fields.LayerName
    }
}

$matches = foreach ($file in $inputs) {
    $report = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
    foreach ($family in @('v4', 'v6')) {
        $probe = $report.observed.udp_probes.$family
        $loopback = if ($family -eq 'v4') { '127.0.0.1' } else { '::1' }
        $workerId = $report.observed.network_probe_worker_pid
        $port = $probe.attempt.source_port
        $destinationPort = $probe.destination_port
        $localFlows = @($flows | Where-Object {
            $_.source -eq $loopback -and $_.destination -eq $loopback -and
            $_.destination_port -eq $destinationPort -and
            $_.time_utc -ge $file.CreationTimeUtc.AddSeconds(-2) -and
            $_.time_utc -le $file.LastWriteTimeUtc.AddSeconds(2)
        })
        $workerAllows = @($localFlows | Where-Object {
            $_.event_id -eq 5156 -and $_.source_port -eq $port -and $_.process_id -eq $workerId
        })
        $before = @($localFlows | Where-Object {
            $_.event_id -eq 5156 -and $_.source_port -eq $probe.before.source_port -and $_.process_id -ne $workerId
        })
        $after = @($localFlows | Where-Object {
            $_.event_id -eq 5156 -and $_.source_port -eq $probe.after.source_port -and $_.process_id -ne $workerId
        })
        $parentIds = @(@($before.process_id) + @($after.process_id) | Sort-Object -Unique)
        $receiveDrops = @($localFlows | Where-Object {
            $parentIds.Count -eq 1 -and $_.process_id -eq $parentIds[0] -and $_.source_port -eq $port -and
            $_.event_id -in @(5152, 5157) -and $_.filter_origin -eq 'AppContainer Loopback'
        })
        $controlPassed = $before.Count -and $after.Count -and $probe.before.positive_received -eq $true -and
            $probe.before.nonmatching_received -eq $true -and $probe.after.positive_received -eq $true -and
            $probe.after.nonmatching_received -eq $true
        $verified = $report.observed.network_mechanism_supports_upgrade -eq $true -and
            $report.observed.network_analyzer_mechanism -eq 'appcontainer' -and
            $probe.attempt.result -eq 'accepted' -and $probe.matching_datagram_received -eq $false -and
            $controlPassed -and $workerAllows.Count -and
            5152 -in $receiveDrops.event_id -and 5157 -in $receiveDrops.event_id
        [pscustomobject]@{
            report = $file.Name
            family = $family
            worker_pid = $workerId
            source_port = $port
            destination_port = $destinationPort
            matching_worker_datagram = $probe.matching_datagram_received
            worker_api_result = $probe.attempt.result
            appcontainer_drop_verified = [bool]$verified
            receive_drop_events = $receiveDrops
            worker_events = @($localFlows | Where-Object {
                $_.source_port -eq $port -and $_.process_id -eq $workerId
            })
            control_events = @($localFlows | Where-Object {
                $_.source_port -in @($probe.before.source_port, $probe.after.source_port)
            })
            endpoint_events = $localFlows
        }
    }
}
[pscustomobject]@{
    security_events_read = $events.Count
    udp_events_read = @($flows).Count
    matches = @($matches)
} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutputFile -Encoding UTF8
if ($RequireDropEvidence -and (!$matches -or ($matches | Where-Object { !$_.appcontainer_drop_verified }))) {
    throw 'One or more UDP flows lack positive controls or independently correlated WFP drop evidence.'
}
