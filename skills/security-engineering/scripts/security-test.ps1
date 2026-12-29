# security-test.ps1 — security-engineering v2.0.0
# Detects and executes project automated test suites (Maven / Gradle / npm).
# Strictly read-only against project source files.
# Exit codes: 0=PASS, 1=FAIL, 2=CONFIG/USAGE_ERROR, 3=BLOCKED (when --strict-tools).

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $scriptDir 'lib\common.ps1')

$parsed = Parse-SecArgs -ArgList $args
if ($parsed.Help) {
    Write-Output 'Usage: security-test.ps1 [<target-dir>] [--config <file>] [--dry-run] [--strict-tools]'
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

Write-Output '=== Automated Security Test Runner (security-engineering v2.0.0) ==='
Write-Output ("Target:     {0}" -f $targetRoot)
Write-Output ("Config:     {0}" -f $(if ($cfg.Found) { $cfg.Path } else { 'default (fail-closed)' }))

# Discover runnable project roots
$mavenDirs = New-Object System.Collections.Generic.List[string]
$gradleDirs = New-Object System.Collections.Generic.List[string]
$npmDirs = New-Object System.Collections.Generic.List[string]

foreach ($f in $det.Files) {
    $leaf = [System.IO.Path]::GetFileName($f.RelPath)
    $parent = Split-Path -Parent $f.FullName
    if ($leaf -eq 'pom.xml' -and ($f.RelPath -notmatch '/.*/')) {
        if (-not $mavenDirs.Contains($parent)) { $mavenDirs.Add($parent) }
    } elseif (($leaf -eq 'build.gradle' -or $leaf -eq 'build.gradle.kts') -and ($f.RelPath -notmatch '/.*/')) {
        if (-not $gradleDirs.Contains($parent)) { $gradleDirs.Add($parent) }
    } elseif ($leaf -eq 'package.json' -and ($f.RelPath -notmatch '/.*/')) {
        try {
            $pkg = Get-Content -LiteralPath $f.FullName -Raw | ConvertFrom-Json
            if ($pkg.scripts -and $pkg.scripts.test -and ($pkg.scripts.test -notmatch 'no test specified')) {
                if (-not $npmDirs.Contains($parent)) { $npmDirs.Add($parent) }
            }
        } catch {}
    }
}

$totalTargets = $mavenDirs.Count + $gradleDirs.Count + $npmDirs.Count
if ($totalTargets -eq 0) {
    Write-Output 'STATUS: NOT_CONFIGURED - no executable Maven, Gradle or npm test suites detected.'
    exit 0
}

$mvnCmd = Get-Command 'mvn' -ErrorAction SilentlyContinue
$gradleCmd = Get-Command 'gradle' -ErrorAction SilentlyContinue
$npmCmd = Get-Command 'npm' -ErrorAction SilentlyContinue

if ($parsed.DryRun) {
    Write-Output 'Mode:       DRY-RUN'
    foreach ($d in $mavenDirs)  { Write-Output "Plan[maven]:  $d -> mvn -B test (or mvnw.cmd)" }
    foreach ($d in $gradleDirs) { Write-Output "Plan[gradle]: $d -> gradle test (or gradlew.bat)" }
    foreach ($d in $npmDirs)    { Write-Output "Plan[npm]:    $d -> npm test" }
    Write-Output 'STATUS: PASS (dry-run validated config and test targets)'
    exit 0
}

$failed = $false
$blocked = $false

foreach ($d in $mavenDirs) {
    $mvnw = Join-Path $d 'mvnw.cmd'
    if (Test-Path -LiteralPath $mvnw) {
        Write-Output "--- Running Maven tests (mvnw.cmd) in $d ---"
        Push-Location $d
        try { & $mvnw -B test; if ($LASTEXITCODE -ne 0) { $failed = $true } } finally { Pop-Location }
    } elseif ($mvnCmd) {
        Write-Output "--- Running Maven tests (mvn) in $d ---"
        Push-Location $d
        try { & $mvnCmd.Source -B test; if ($LASTEXITCODE -ne 0) { $failed = $true } } finally { Pop-Location }
    } else {
        Write-Output "STATUS: BLOCKED - Maven not installed for $d"
        $blocked = $true
    }
}

foreach ($d in $gradleDirs) {
    $gradlew = Join-Path $d 'gradlew.bat'
    if (Test-Path -LiteralPath $gradlew) {
        Write-Output "--- Running Gradle tests (gradlew.bat) in $d ---"
        Push-Location $d
        try { & $gradlew test; if ($LASTEXITCODE -ne 0) { $failed = $true } } finally { Pop-Location }
    } elseif ($gradleCmd) {
        Write-Output "--- Running Gradle tests (gradle) in $d ---"
        Push-Location $d
        try { & $gradleCmd.Source test; if ($LASTEXITCODE -ne 0) { $failed = $true } } finally { Pop-Location }
    } else {
        Write-Output "STATUS: BLOCKED - Gradle not installed for $d"
        $blocked = $true
    }
}

foreach ($d in $npmDirs) {
    if ($npmCmd) {
        Write-Output "--- Running npm tests in $d ---"
        Push-Location $d
        try { & $npmCmd.Source test; if ($LASTEXITCODE -ne 0) { $failed = $true } } finally { Pop-Location }
    } else {
        Write-Output "STATUS: BLOCKED - npm not installed for $d"
        $blocked = $true
    }
}

if ($failed) {
    Write-Output 'STATUS: FAIL'
    exit 1
}
if ($blocked -and $strict) {
    Write-Output 'STATUS: BLOCKED'
    exit 3
}
if ($blocked) {
    Write-Output 'STATUS: BLOCKED (missing local test runner binary)'
    exit 0
}
Write-Output 'STATUS: PASS'
exit 0
