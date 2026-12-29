# dependency-audit.ps1 — security-engineering v2.0.0
# Audits package/build manifests for insecure registries/unpinned versions and checks CVE scanners.
# Strictly read-only (never modifies lockfiles or runs mutating installs).
# Exit codes: 0=PASS, 1=FAIL, 2=CONFIG/USAGE_ERROR, 3=BLOCKED (when --strict-tools).

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $scriptDir 'lib\common.ps1')

$parsed = Parse-SecArgs -ArgList $args
if ($parsed.Help) {
    Write-Output 'Usage: dependency-audit.ps1 [<target-dir>] [--config <file>] [--dry-run] [--strict-tools]'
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
$det = Detect-RepoStack -Root $targetRoot -IgnorePaths $cfg.IgnorePaths
$trivyCmd = Get-Command 'trivy' -ErrorAction SilentlyContinue
$npmCmd = Get-Command 'npm' -ErrorAction SilentlyContinue
$mvnCmd = Get-Command 'mvn' -ErrorAction SilentlyContinue

Write-Output '=== Dependency Audit (security-engineering v2.0.0) ==='
Write-Output ("Target:     {0}" -f $targetRoot)
Write-Output ("Config:     {0}" -f $(if ($cfg.Found) { $cfg.Path } else { 'default (fail-closed)' }))
Write-Output ("BuildTools: {0}" -f $(if ($det.BuildTools.Count -gt 0) { $det.BuildTools -join ',' } else { 'none' }))

if ($parsed.DryRun) {
    Write-Output 'Mode:       DRY-RUN'
    Write-Output ("Tool[trivy]: {0}" -f $(if ($trivyCmd) { 'AVAILABLE' } else { 'BLOCKED (not installed)' }))
    Write-Output ("Tool[mvn]:   {0}" -f $(if ($mvnCmd) { 'AVAILABLE' } else { 'MISSING' }))
    Write-Output ("Tool[npm]:   {0}" -f $(if ($npmCmd) { 'AVAILABLE' } else { 'MISSING' }))
    if ($det.BuildTools.Count -eq 0) {
        Write-Output 'STATUS: NOT_CONFIGURED (no supported dependency manifests detected)'
        exit 0
    }
    if (-not $trivyCmd -and $strict) {
        Write-Output 'STATUS: BLOCKED (--strict-tools set and trivy is missing)'
        exit 3
    }
    Write-Output 'STATUS: PASS (dry-run validated config and prerequisites)'
    exit 0
}

if ($det.BuildTools.Count -eq 0) {
    Write-Output 'STATUS: NOT_CONFIGURED - no Maven, Gradle or npm manifests detected.'
    exit 0
}

Write-Output ''
Write-Output '--- [1/2] Manifest Integrity & Registry Transport Check ---'
$scan = Invoke-RuleScan -Kind 'dep' -Files $det.Files -Signals $det.Signals -Exclusions $cfg.Exclusions

foreach ($ex in $scan.Exceptions) {
    Write-Output ("EXCEPTION_APPROVED [{0}] {1}:{2} - {3} (approved_by={4}, expires={5})" -f $ex.Finding.Id, $ex.Finding.Path, $ex.Finding.Line, $ex.Reason, $ex.Approved, $ex.Expires)
}
foreach ($f in $scan.Findings) {
    Write-Output ("FAIL [{0}] ({1}) {2}:{3} - {4}" -f $f.Id, $f.Severity, $f.Path, $f.Line, $f.Description)
}

Write-Output ''
Write-Output '--- [2/2] Vulnerability Database Scan (trivy) ---'
$blocked = $false
$trivyFailed = $false
if ($trivyCmd) {
    & $trivyCmd.Source fs --severity CRITICAL,HIGH --exit-code 1 $targetRoot
    if ($LASTEXITCODE -ne 0) { $trivyFailed = $true }
} else {
    $blocked = $true
    Write-Output 'STATUS: BLOCKED - trivy binary is not installed locally. Run in CI or install trivy for CVE DB matching.'
}

Write-Output ''
Write-Output ("Summary: findings={0} exceptions_approved={1} external_blocked={2}" -f $scan.Findings.Count, $scan.Exceptions.Count, $blocked)

if ($trivyFailed -or $scan.Findings.Count -gt 0) {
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
