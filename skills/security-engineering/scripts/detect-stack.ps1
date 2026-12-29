# detect-stack.ps1 — security-engineering v2.0.0
# Detects active technology stacks and marks absent layers as NOT_CONFIGURED.
# Strictly read-only. Exit codes: 0=PASS, 1=FAIL (required layer missing), 2=CONFIG/USAGE_ERROR.

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $scriptDir 'lib\common.ps1')

$parsed = Parse-SecArgs -ArgList $args
if ($parsed.Help) {
    Write-Output 'Usage: detect-stack.ps1 [<target-dir>] [--config <file>] [--dry-run] [--strict-tools] [--json]'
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

$det = Detect-RepoStack -Root $targetRoot -IgnorePaths $cfg.IgnorePaths
$missingRequired = Test-RequiredLayers -Config $cfg -Layers $det.Layers

if ($parsed.Json) {
    $out = [ordered]@{
        schema_version   = '2.0'
        tool             = 'detect-stack'
        dry_run          = [bool]$parsed.DryRun
        config_found     = [bool]$cfg.Found
        adapters         = @($det.Adapters)
        build_tools      = @($det.BuildTools)
        layers           = $det.Layers
        missing_required = @($missingRequired)
        status           = if ($missingRequired.Count -gt 0) { 'FAIL' } else { 'PASS' }
    }
    $out | ConvertTo-Json -Depth 4
    if ($missingRequired.Count -gt 0) { exit 1 }
    exit 0
}

Write-Output '=== Stack & Layer Detection (security-engineering v2.0.0) ==='
Write-Output ("Target:  {0}" -f $targetRoot)
Write-Output ("Config:  {0}" -f $(if ($cfg.Found) { $cfg.Path } else { 'default (fail-closed)' }))
if ($parsed.DryRun) { Write-Output 'Mode:    DRY-RUN (read-only fingerprint only)' }
Write-Output ''
Write-Output 'Adapters:'
if ($det.Adapters.Count -eq 0) {
    Write-Output '  (none detected)'
} else {
    foreach ($a in $det.Adapters) { Write-Output "  - $a" }
}
Write-Output ''
Write-Output 'Layers:'
foreach ($prop in $det.Layers.PSObject.Properties) {
    Write-Output ("  {0}={1}" -f $prop.Name, $prop.Value)
}
Write-Output ''
Write-Output ("BuildTools: {0}" -f $(if ($det.BuildTools.Count -gt 0) { $det.BuildTools -join ',' } else { 'none' }))
Write-Output ("FilesScanned: {0}" -f $det.Files.Count)

if ($missingRequired.Count -gt 0) {
    Write-Output ''
    Write-Output ("FAIL: Required layer(s) not configured: {0}" -f ($missingRequired -join ', '))
    exit 1
}

Write-Output ''
Write-Output 'STATUS: PASS'
exit 0
