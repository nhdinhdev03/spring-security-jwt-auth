# secret-scan.ps1 — security-engineering v2.1.0
# Scans working-tree files for hardcoded secrets without printing raw values (<REDACTED>).
# Checks for gitleaks without faking results. Strictly read-only.
# Exit codes: 0=PASS, 1=FAIL, 2=CONFIG/USAGE_ERROR, 3=BLOCKED (when --strict-tools).

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $scriptDir 'lib\common.ps1')

$parsed = Parse-SecArgs -ArgList $args
if ($parsed.Help) {
    Write-Output 'Usage: secret-scan.ps1 [<target-dir>] [--config <file>] [--dry-run] [--strict-tools]'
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

$cfg = Load-SecConfig -TargetDir $targetRoot -ExplicitConfig $parsed.ConfigPath
if ($cfg.Errors.Count -gt 0) {
    foreach ($e in $cfg.Errors) { [Console]::Error.WriteLine("CONFIG_ERROR: $e") }
    exit 2
}

$strict = $parsed.StrictTools -or $cfg.StrictTools
$gitleaksCmd = Get-Command 'gitleaks' -ErrorAction SilentlyContinue
$det = Detect-RepoStack -Root $targetRoot -IgnorePaths $cfg.IgnorePaths

Write-Output '=== Secret Scan (security-engineering v2.1.0) ==='
Write-Output ("Target:  {0}" -f $targetRoot)
Write-Output ("Config:  {0}" -f $(if ($cfg.Found) { $cfg.Path } else { 'default (fail-closed)' }))

if ($parsed.DryRun) {
    Write-Output 'Mode:    DRY-RUN'
    Write-Output ("ExternalScanner[gitleaks]: {0}" -f $(if ($gitleaksCmd) { 'AVAILABLE' } else { 'BLOCKED (not installed)' }))
    Write-Output ("PlannedFiles: {0}" -f $det.Files.Count)
    Write-Output 'STATUS: PASS (dry-run validated config and prerequisites)'
    if (-not $gitleaksCmd -and $strict) {
        Write-Output 'STATUS: BLOCKED (--strict-tools set and gitleaks is missing)'
        exit 3
    }
    exit 0
}

$blocked = $false
$gitleaksFailed = $false

Write-Output ''
Write-Output '--- [1/2] External Secret Scanner (gitleaks) ---'
if ($gitleaksCmd) {
    $gitDir = Join-Path $targetRoot '.git'
    if (Test-Path -LiteralPath $gitDir) {
        & $gitleaksCmd.Source detect --source $targetRoot --redact --no-banner
        if ($LASTEXITCODE -ne 0) { $gitleaksFailed = $true }
    } else {
        & $gitleaksCmd.Source detect --source $targetRoot --no-git --redact --no-banner
        if ($LASTEXITCODE -ne 0) { $gitleaksFailed = $true }
    }
} else {
    $blocked = $true
    Write-Output 'STATUS: BLOCKED - gitleaks binary is not installed; continuing with built-in redacted pattern scan.'
}

Write-Output ''
Write-Output '--- [2/2] Built-In Redacted Credential Pattern Scan ---'
$scan = Invoke-RuleScan -Kind 'secret' -Files $det.Files -Signals $det.Signals -Exclusions $cfg.Exclusions

foreach ($ex in $scan.Exceptions) {
    Write-Output ("EXCEPTION_APPROVED [{0}] {1}:{2} - {3} (approved_by={4}, expires={5})" -f $ex.Finding.Id, $ex.Finding.Path, $ex.Finding.Line, $ex.Reason, $ex.Approved, $ex.Expires)
}

foreach ($f in $scan.Findings) {
    Write-Output ("FAIL [{0}] ({1}) {2}:{3} - {4} [value={5}]" -f $f.Id, $f.Severity, $f.Path, $f.Line, $f.Description, $f.Detail)
}

Write-Output ''
Write-Output ("Summary: findings={0} exceptions_approved={1} external_blocked={2}" -f $scan.Findings.Count, $scan.Exceptions.Count, $blocked)

if ($gitleaksFailed -or $scan.Findings.Count -gt 0) {
    Write-Output 'STATUS: FAIL'
    exit 1
}
if ($blocked -and $strict) {
    Write-Output 'STATUS: BLOCKED'
    exit 3
}
if ($scan.Exceptions.Count -gt 0) {
    Write-Output 'STATUS: EXCEPTION_APPROVED'
    exit 0
}
Write-Output 'STATUS: PASS'
exit 0
