# static-analysis.ps1 — security-engineering v2.1.0
# Polyglot static anti-pattern check across configured layers; checks semgrep without faking results.
# Strictly read-only. Exit codes: 0=PASS, 1=FAIL, 2=CONFIG/USAGE_ERROR, 3=BLOCKED (when --strict-tools).

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $scriptDir 'lib\common.ps1')

$parsed = Parse-SecArgs -ArgList $args
if ($parsed.Help) {
    Write-Output 'Usage: static-analysis.ps1 [<target-dir>] [--config <file>] [--dry-run] [--strict-tools]'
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
$semgrepCmd = Get-Command 'semgrep' -ErrorAction SilentlyContinue

Write-Output '=== Static Analysis (security-engineering v2.1.0) ==='
Write-Output ("Target:   {0}" -f $targetRoot)
Write-Output ("Config:   {0}" -f $(if ($cfg.Found) { $cfg.Path } else { 'default (fail-closed)' }))
Write-Output ("Adapters: {0}" -f $(if ($det.Adapters.Count -gt 0) { $det.Adapters -join ',' } else { 'none' }))
Write-Output ("database={0}" -f $det.Layers.database)
Write-Output ("authentication={0}" -f $det.Layers.authentication)
Write-Output ("docker={0}" -f $det.Layers.docker)
Write-Output ("ci_cd={0}" -f $det.Layers.ci_cd)

if ($parsed.DryRun) {
    Write-Output 'Mode:     DRY-RUN'
    Write-Output ("ExternalScanner[semgrep]: {0}" -f $(if ($semgrepCmd) { 'AVAILABLE' } else { 'BLOCKED (not installed)' }))
    Write-Output ("PlannedFiles: {0}" -f $det.Files.Count)
    if (-not $semgrepCmd -and $strict) {
        Write-Output 'STATUS: BLOCKED (--strict-tools set and semgrep is missing)'
        exit 3
    }
    Write-Output 'STATUS: PASS (dry-run validated config and prerequisites)'
    exit 0
}

$blocked = $false
$semgrepFailed = $false

Write-Output ''
Write-Output '--- [1/2] External SAST Scanner (semgrep) ---'
if ($semgrepCmd) {
    & $semgrepCmd.Source scan --config auto --error $targetRoot
    if ($LASTEXITCODE -ne 0) { $semgrepFailed = $true }
} else {
    $blocked = $true
    Write-Output 'STATUS: BLOCKED - semgrep binary is not installed locally; continuing with built-in rule scan.'
}

Write-Output ''
Write-Output '--- [2/2] Built-In Polyglot Security Rule Scan ---'
$scan = Invoke-RuleScan -Kind 'static' -Files $det.Files -Signals $det.Signals -Exclusions $cfg.Exclusions

# Structural check: Dockerfile missing any non-root USER instruction (only when docker=CONFIGURED)
if ($det.Signals.docker) {
    foreach ($f in $det.Files) {
        $leaf = [System.IO.Path]::GetFileName($f.RelPath)
        if ($leaf -match '^(Dockerfile|Dockerfile\..+|Containerfile)$') {
            $lines = @()
            try { $lines = [System.IO.File]::ReadAllLines($f.FullName, [System.Text.Encoding]::UTF8) } catch { continue }
            $hasUser = $false
            foreach ($l in $lines) {
                if ($l -match '^\s*USER\s+\S+') { $hasUser = $true }
            }
            if (-not $hasUser) {
                $excl = Find-MatchingExclusion -RuleId 'DOCKER-CFG-001' -RelPath $f.RelPath -Exclusions $cfg.Exclusions
                $item = [pscustomobject]@{
                    Id          = 'DOCKER-CFG-001'
                    Severity    = 'HIGH'
                    Path        = $f.RelPath
                    Line        = 1
                    Description = 'Dockerfile has no USER directive (container defaults to root)'
                    Detail      = '<REDACTED>'
                }
                if ($null -ne $excl) {
                    $scan.Exceptions.Add([pscustomobject]@{ Finding = $item; Reason = $excl.reason; Approved = $excl.approved_by; Expires = $excl.expires_at })
                } else {
                    $scan.Findings.Add($item)
                }
            }
        }
    }
}

foreach ($ex in $scan.Exceptions) {
    Write-Output ("EXCEPTION_APPROVED [{0}] {1}:{2} - {3} (approved_by={4}, expires={5})" -f $ex.Finding.Id, $ex.Finding.Path, $ex.Finding.Line, $ex.Reason, $ex.Approved, $ex.Expires)
}

foreach ($f in $scan.Findings) {
    Write-Output ("FAIL [{0}] ({1}) {2}:{3} - {4}" -f $f.Id, $f.Severity, $f.Path, $f.Line, $f.Description)
}

Write-Output ''
Write-Output ("Summary: findings={0} exceptions_approved={1} external_blocked={2}" -f $scan.Findings.Count, $scan.Exceptions.Count, $blocked)

if ($semgrepFailed -or $scan.Findings.Count -gt 0) {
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
