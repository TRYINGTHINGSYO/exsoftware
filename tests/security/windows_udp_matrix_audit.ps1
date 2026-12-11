param(
    [Parameter(Mandatory)][string]$Matrix,
    [Parameter(Mandatory)][string]$OutputFile,
    [switch]$RequireDropEvidence,
    [switch]$RequireGuestLocal
)

# Run separately from the probe user so evidence comes from the guest Security log.
$ErrorActionPreference = 'Stop'
$report = Get-Content -LiteralPath $Matrix -Raw | ConvertFrom-Json
if ($report.schema -ne 'exsoftware.udp-matrix') { throw 'Unrecognized matrix' }
$style = [Globalization.DateTimeStyles]::RoundtripKind
$start = [DateTime]::Parse($report.started_utc, $null, $style).AddSeconds(-1)
$end = [DateTime]::Parse($report.ended_utc, $null, $style).AddSeconds(1)
$events = @(Get-WinEvent -FilterHashtable @{
    LogName = 'Security'; Id = @(5152, 5156, 5157)
    StartTime = $start; EndTime = $end
} -ErrorAction Stop)
$flows = @(foreach ($event in $events) {
    $fields = @{}
    foreach ($field in ([xml]$event.ToXml()).Event.EventData.Data) {
        $fields[$field.Name] = $field.'#text'
    }
    if ($fields.Protocol -ne '17') { continue }
    $processId = $fields.ProcessId
    if ($processId -match '^0x[0-9a-f]+$') { $processId = [Convert]::ToInt64($processId.Substring(2), 16) }
    [pscustomobject]@{
        event_id = $event.Id
        record_id = $event.RecordId
        date = $event.TimeCreated.ToUniversalTime()
        process_id = $processId
        source = $fields.SourceAddress
        source_port = $fields.SourcePort
        destination = $fields.DestAddress
        destination_port = $fields.DestPort
        filter_origin = $fields.FilterOrigin
        layer = $fields.LayerName
    }
})

function Find-Flow($leg, $address) {
    if (!$leg -or !$leg.source_port -or !$leg.destination_port) { return }
    $since = [DateTime]::Parse($leg.started_utc, $null, $style).ToUniversalTime()
    $until = [DateTime]::Parse($leg.ended_utc, $null, $style).ToUniversalTime().AddSeconds(1)
    $flows | Where-Object {
        $_.date -ge $since -and $_.date -le $until -and $_.source -eq $address -and
        $_.destination -eq $address -and $_.source_port -eq $leg.source_port -and
        $_.destination_port -eq $leg.destination_port
    }
}

$summary = @(foreach ($case in $report.cases) {
    $reverse = $case.direction -eq 'parent-to-worker'
    $controlEvidence = @(foreach ($label in 'before','after') {
        $leg = $case.$label
        $senderId = if ($reverse) { $report.parent_pid } else { $leg.worker_pid }
        $permit = @(Find-Flow $leg $case.address | Where-Object {
            $_.process_id -eq $senderId -and $_.event_id -eq 5156
        })
        [pscustomobject]@{
            label = $label
            matching_received = $leg.received
            unrelated_received = $leg.wrong_received
            permits = $permit
            passed = [bool]($leg.received -eq $true -and $leg.wrong_received -eq $true -and $permit.Count)
        }
    })
    $leg = $case.contained
    $senderId = if ($reverse) { $report.parent_pid } else { $leg.worker_pid }
    $receiverId = if ($reverse) { $leg.worker_pid } else { $report.parent_pid }
    $matching = @(Find-Flow $leg $case.address)
    $permits = @($matching | Where-Object { $_.process_id -eq $senderId -and $_.event_id -eq 5156 })
    $receiveDrops = @($matching | Where-Object {
        $_.process_id -eq $receiverId -and $_.event_id -in @(5152, 5157) -and
        $_.filter_origin -eq 'AppContainer Loopback'
    })
    $senderDenial = @($matching | Where-Object {
        $_.process_id -eq $senderId -and $_.event_id -eq 5157 -and
        $_.filter_origin -eq 'AppContainer Loopback'
    })
    $verdict = if ($leg.received -eq $true -or $leg.wrong_received -eq $true) { 'delivered' }
    elseif ($case.error -or !$leg.appcontainer -or !$leg.job_assigned -or
        $leg.received -ne $false -or $leg.wrong_received -ne $false -or
        @($controlEvidence | Where-Object { $_.passed }).Count -ne 2) { 'inconclusive' }
    elseif ($leg.sent -eq 32 -and $permits.Count -and 5152 -in $receiveDrops.event_id -and
        5157 -in $receiveDrops.event_id) { 'receive-drop-confirmed' }
    elseif (($leg.send_winerror -eq 10013 -or
        ($leg.child.stage -eq 'send' -and $leg.child.winerror -eq 10013)) -and
        $senderDenial.Count) { 'send-denial-confirmed' }
    else { 'inconclusive' }
    [pscustomobject]@{
        scope = $case.scope
        family = $case.family
        direction = $case.direction
        verdict = $verdict
        control_evidence = $controlEvidence
        sender_pid = $senderId
        receiver_pid = $receiverId
        flow_events = $matching
        worker = $leg
        error = $case.error
    }
})
$addresses = @{
    loopback = @{ '4' = '127.0.0.1'; '6' = '::1' }
    'guest-local' = @{ '4' = '198.18.0.1'; '6' = 'fd7f:6578:736f::1' }
}
$scopes = @('loopback')
if ($RequireGuestLocal -or 'guest-local' -in $report.cases.scope) { $scopes += 'guest-local' }
$complete = $summary.Count -eq ($scopes.Count * 4)
foreach ($scope in $scopes) {
    foreach ($version in 4,6) {
        foreach ($direction in 'parent-to-worker','worker-to-parent') {
            $rows = @($report.cases | Where-Object {
                $_.scope -eq $scope -and $_.family -eq $version -and $_.direction -eq $direction -and
                $_.address -eq $addresses[$scope][[string]$version]
            })
            if ($rows.Count -ne 1) { $complete = $false }
        }
    }
}
[pscustomobject]@{ security_events_read = $events.Count; complete_matrix = $complete; cases = $summary } |
    ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $OutputFile -Encoding UTF8
if ($RequireDropEvidence -and (!$complete -or @($summary | Where-Object {
    $_.verdict -notin @('receive-drop-confirmed', 'send-denial-confirmed')
}).Count)) { throw 'UDP delivery occurred or evidence was incomplete. See the case report.' }
