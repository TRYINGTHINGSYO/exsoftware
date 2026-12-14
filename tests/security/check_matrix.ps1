# Parse the private host and embedded guest controllers without running either.
param([Parameter(Mandatory)][string]$Controller)
$ErrorActionPreference = 'Stop'
function Parse-Source($source) {
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($source,[ref]$null,[ref]$errors)
    if ($errors) { throw $errors[0] }
    return $ast
}
$hostCode = Get-Content -Raw -LiteralPath $Controller
$tree = Parse-Source $hostCode
$runner = $tree.Find({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$runner'},$true)
$guest = Parse-Source $runner.Right.Expression.Value
foreach ($name in 'Assert-FreshPhase','Wait-Start','Test-AppContainerBlockRefresh') {
    $root = if ($name -eq 'Test-AppContainerBlockRefresh') { $tree } else { $guest }
    $node = $root.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    if (!$node) { throw "Missing $name" }
    . ([scriptblock]::Create($node.Extent.Text))
}
$now = [DateTimeOffset]::UtcNow
foreach ($s in 20,60) { Assert-FreshPhase ($now.AddSeconds($s)) $now }
foreach ($s in -1500,0,4,91) {
    try { Assert-FreshPhase ($now.AddSeconds($s)) $now; throw 'Accepted invalid marker' }
    catch { if ($_.Exception.Message -notlike 'Stale or unexpected*') { throw } }
}
$event = @{Id=4957; Fields=@{RuleId='PrivateNetwork Inbound Default Rule'; RuleAttr='Remote Addresses'}}
if (Test-AppContainerBlockRefresh $event 'test' @{}) { throw 'Accepted 4957' }
$run = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $run | Out-Null
try {
    $now.AddSeconds(60).ToString('o') | Set-Content "$run\start.txt"
    $null = Wait-Start 'start.txt'
    'degraded' | Set-Content "$run\host-abort.txt"
    try { Wait-Start 'start.txt'; throw 'Ignored host abort' }
    catch { if ($_.Exception.Message -notlike 'Controller aborted*') { throw } }
} finally {
    Remove-Item -LiteralPath "$run\start.txt","$run\host-abort.txt" -ErrorAction SilentlyContinue
    [IO.Directory]::Delete($run)
}
'Controller regression checks passed'
