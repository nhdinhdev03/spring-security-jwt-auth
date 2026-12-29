# run-all.ps1 — security-engineering v2.1.0
# Runs all 5 portable checks in order and prints a unified 5-state summary gate.
# Strictly read-only. Exit code precedence: 2 (CONFIG/USAGE) > 1 (FAIL) > 3 (BLOCKED) > 0 (PASS).

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $scriptDir 'lib\common.ps1')

$parsed = Parse-SecArgs -ArgList $args
if ($parsed.Help) {
    Write-Output 'Usage: run-all.ps1 [<target-dir>] [--config <file>] [--dry-run] [--strict-tools]'
    exit 0
}
if ($parsed.Error) {
    [Console]::Error.WriteLine("ERROR: $($parsed.Error)")
    exit 2
}
if (-not (Test-Path -LiteralPath $parsed.TargetDir -PathType Container)) {
    [Console]::Error.WriteLine("ERROR: Target directory not found: $($parsed.TargetDir)")
    exit 2
}
$targetRoot = (Resolve-Path -LiteralPath $parsed.TargetDir).Path

$forward = @($targetRoot)
if ($parsed.ConfigPath) { $forward += @('--config', $parsed.ConfigPath) }
if ($parsed.DryRun)     { $forward += '--dry-run' }
if ($parsed.StrictTools){ $forward += '--strict-tools' }

$steps = @(
    @{ Name = 'detect-stack';     Script = 'detect-stack.ps1' },
    @{ Name = 'secret-scan';      Script = 'secret-scan.ps1' },
    @{ Name = 'dependency-audit'; Script = 'dependency-audit.ps1' },
    @{ Name = 'static-analysis';  Script = 'static-analysis.ps1' },
    @{ Name = 'security-test';    Script = 'security-test.ps1' }
)

$results = New-Object System.Collections.Generic.List[object]
$hasConfigErr = $false
$hasFail = $false
$hasBlocked = $false

foreach ($s in $steps) {
    Write-Output ''
    Write-Output ("==================== [{0}] ====================" -f $s.Name)
    $scriptPath = Join-Path $scriptDir $s.Script
    $output = & $scriptPath @forward 2>&1
    $code = $LASTEXITCODE
    $text = ($output | Out-String)
    Write-Output $text.TrimEnd()

    $state = 'PASS'
    if ($code -eq 2) { $state = 'CONFIG_ERROR'; $hasConfigErr = $true }
    elseif ($code -eq 1) { $state = 'FAIL'; $hasFail = $true }
    elseif ($code -eq 3) { $state = 'BLOCKED'; $hasBlocked = $true }
    elseif ($text -match 'STATUS:\s*NOT_CONFIGURED') { $state = 'NOT_CONFIGURED' }
    elseif ($text -match 'STATUS:\s*EXCEPTION_APPROVED') { $state = 'EXCEPTION_APPROVED' }

    $results.Add([pscustomobject]@{
        Check = $s.Name
        State = $state
        Exit  = $code
    })
}

Write-Output ''
Write-Output '==================== 5-STATE SUMMARY (v2.1.0) ===================='
foreach ($r in $results) {
    Write-Output ("  {0,-18} {1,-18} (exit {2})" -f $r.Check, $r.State, $r.Exit)
}

if ($hasConfigErr) {
    Write-Output 'OVERALL: CONFIG_ERROR'
    exit 2
}
if ($hasFail) {
    Write-Output 'OVERALL: FAIL'
    exit 1
}
if ($hasBlocked) {
    Write-Output 'OVERALL: BLOCKED'
    exit 3
}
Write-Output 'OVERALL: PASS'
exit 0
