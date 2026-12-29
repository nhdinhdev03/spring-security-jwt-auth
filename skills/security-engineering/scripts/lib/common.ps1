# Shared helpers for security-engineering v2.1.0 PowerShell scripts (Windows PowerShell 5.1+ & pwsh 7+)
# Strictly read-only against target repositories; zero hardcoded project identifiers.

$script:SecLibDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:RulesFile = Join-Path $script:SecLibDir 'rules.tsv'

function Parse-SecArgs {
    param([string[]]$ArgList)
    $result = [ordered]@{
        TargetDir   = '.'
        ConfigPath  = ''
        DryRun      = $false
        StrictTools = $false
        Json        = $false
        Help        = $false
        Error       = ''
    }
    $positional = New-Object System.Collections.Generic.List[string]
    $i = 0
    while ($i -lt $ArgList.Count) {
        $a = $ArgList[$i]
        switch ($a) {
            '--dry-run'      { $result.DryRun = $true }
            '--strict-tools' { $result.StrictTools = $true }
            '--json'         { $result.Json = $true }
            '-h'             { $result.Help = $true }
            '--help'         { $result.Help = $true }
            '--config' {
                if ($i + 1 -ge $ArgList.Count) {
                    $result.Error = 'Missing value for --config'
                    return [pscustomobject]$result
                }
                $i++
                $result.ConfigPath = $ArgList[$i]
            }
            default {
                if ($a.StartsWith('--config=')) {
                    $result.ConfigPath = $a.Substring(9)
                } elseif ($a.StartsWith('-')) {
                    $result.Error = "Unknown flag: $a"
                    return [pscustomobject]$result
                } else {
                    $positional.Add($a)
                }
            }
        }
        $i++
    }
    if ($positional.Count -gt 1) {
        $result.Error = "Unexpected extra positional arguments: $($positional -join ' ')"
        return [pscustomobject]$result
    }
    if ($positional.Count -eq 1) {
        $result.TargetDir = $positional[0]
    }
    return [pscustomobject]$result
}

function Strip-YamlComment {
    param([string]$Line)
    $inSingle = $false
    $inDouble = $false
    for ($i = 0; $i -lt $Line.Length; $i++) {
        $ch = $Line[$i]
        if ($ch -eq "'" -and -not $inDouble) { $inSingle = -not $inSingle }
        elseif ($ch -eq '"' -and -not $inSingle -and ($i -eq 0 -or $Line[$i - 1] -ne '\')) { $inDouble = -not $inDouble }
        elseif ($ch -eq '#' -and -not $inSingle -and -not $inDouble) {
            if ($i -eq 0 -or $Line[$i - 1] -match '\s') {
                return $Line.Substring(0, $i).TrimEnd()
            }
        }
    }
    return $Line.TrimEnd()
}

function Unquote-YamlValue {
    param([string]$Val)
    if ($null -eq $Val) { return '' }
    $v = $Val.Trim()
    if ($v.Length -ge 2) {
        if (($v.StartsWith('"') -and $v.EndsWith('"')) -or ($v.StartsWith("'") -and $v.EndsWith("'"))) {
            $v = $v.Substring(1, $v.Length - 2)
        }
    }
    return $v.Trim()
}

function Test-NullOrPlaceholderReason {
    param([string]$Val)
    if ([string]::IsNullOrWhiteSpace($Val)) { return $true }
    $lower = $Val.Trim().ToLowerInvariant()
    if ($lower -in @('null', '~', 'tbd', 'todo', 'n/a', 'na', 'none', 'pending', '-')) { return $true }
    return $false
}

function Load-SecConfig {
    param(
        [string]$TargetDir,
        [string]$ExplicitConfig
    )
    $cfg = [ordered]@{
        Path           = ''
        Found          = $false
        StrictTools    = $false
        FailClosed     = $true
        RedactSecrets  = $true
        IgnorePaths    = [System.Collections.Generic.List[string]]::new()
        LayersRequired = @{}
        Exclusions     = [System.Collections.Generic.List[object]]::new()
        Errors         = [System.Collections.Generic.List[string]]::new()
    }
    foreach ($d in @('.git', 'node_modules', 'target', 'build', 'dist', 'coverage', 'skills', 'security-reports')) {
        $cfg.IgnorePaths.Add($d)
    }

    $candidates = @()
    if (-not [string]::IsNullOrWhiteSpace($ExplicitConfig)) {
        if (-not (Test-Path -LiteralPath $ExplicitConfig -PathType Leaf)) {
            $cfg.Errors.Add("Config file not found: $ExplicitConfig")
            return [pscustomobject]$cfg
        }
        $candidates = @((Resolve-Path -LiteralPath $ExplicitConfig).Path)
    } else {
        $p1 = Join-Path $TargetDir 'security.config.yml'
        $p2 = Join-Path $TargetDir '.security\security.config.yml'
        if (Test-Path -LiteralPath $p1 -PathType Leaf) { $candidates = @($p1) }
        elseif (Test-Path -LiteralPath $p2 -PathType Leaf) { $candidates = @($p2) }
    }

    if ($candidates.Count -eq 0) {
        return [pscustomobject]$cfg
    }

    $cfg.Found = $true
    $cfg.Path = $candidates[0]
    $lines = Get-Content -LiteralPath $cfg.Path -Encoding UTF8

    $section = ''
    $subSection = ''
    $inExclusions = $false
    $currentExcl = $null
    $customIgnore = New-Object System.Collections.Generic.List[string]
    $sawIgnoreList = $false
    $todayUtc = [DateTime]::UtcNow.Date

    function Finalize-Excl {
        param($Excl, $Idx)
        if ($null -eq $Excl) { return }
        $label = if ($Excl.id) { "exclusion '$($Excl.id)'" } else { "exclusion #$Idx" }
        if (Test-NullOrPlaceholderReason $Excl.id) {
            $cfg.Errors.Add("$label is missing a non-empty 'id'")
        }
        if (Test-NullOrPlaceholderReason $Excl.target) {
            $cfg.Errors.Add("$label is missing a non-empty 'target'")
        }
        if (Test-NullOrPlaceholderReason $Excl.reason) {
            $cfg.Errors.Add("$label is missing a non-empty 'reason' (mandatory for all exclusions)")
        }
        if (Test-NullOrPlaceholderReason $Excl.approved_by) {
            $cfg.Errors.Add("$label is missing a non-empty 'approved_by'")
        }
        if ([string]::IsNullOrWhiteSpace($Excl.expires_at)) {
            $cfg.Errors.Add("$label is missing 'expires_at' (expected YYYY-MM-DD)")
        } else {
            $parsed = [DateTime]::MinValue
            $ok = [DateTime]::TryParseExact(
                $Excl.expires_at,
                'yyyy-MM-dd',
                [System.Globalization.CultureInfo]::InvariantCulture,
                [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal,
                [ref]$parsed
            )
            if (-not $ok) {
                $cfg.Errors.Add("$label has invalid 'expires_at' value '$($Excl.expires_at)' (expected YYYY-MM-DD)")
            } elseif ($parsed.Date -lt $todayUtc) {
                $cfg.Errors.Add("$label expired on $($Excl.expires_at)")
            }
        }
        $cfg.Exclusions.Add([pscustomobject]$Excl)
    }

    $exclIdx = 0
    for ($ln = 0; $ln -lt $lines.Count; $ln++) {
        $raw = $lines[$ln]
        $clean = Strip-YamlComment $raw
        if ([string]::IsNullOrWhiteSpace($clean)) { continue }

        if ($clean -match '^([A-Za-z_][A-Za-z0-9_-]*):\s*(.*)$') {
            # Top-level key
            if ($inExclusions -and $null -ne $currentExcl) {
                $exclIdx++
                Finalize-Excl $currentExcl $exclIdx
                $currentExcl = $null
            }
            $section = $Matches[1]
            $val = Unquote-YamlValue $Matches[2]
            $subSection = ''
            $inExclusions = ($section -eq 'exclusions')
            if ($inExclusions -and $val -and $val -ne '[]') {
                $cfg.Errors.Add("Invalid exclusions value at line $($ln + 1): expected YAML list or []")
            }
            continue
        }

        if ($inExclusions) {
            if ($clean -match '^\s*-\s*([A-Za-z_][A-Za-z0-9_-]*):\s*(.*)$') {
                if ($null -ne $currentExcl) {
                    $exclIdx++
                    Finalize-Excl $currentExcl $exclIdx
                }
                $currentExcl = [ordered]@{
                    id          = ''
                    target      = ''
                    reason      = ''
                    approved_by = ''
                    expires_at  = ''
                }
                $k = $Matches[1]
                $v = Unquote-YamlValue $Matches[2]
                if ($currentExcl.Contains($k)) { $currentExcl[$k] = $v }
            } elseif ($clean -match '^\s+([A-Za-z_][A-Za-z0-9_-]*):\s*(.*)$') {
                if ($null -eq $currentExcl) {
                    $cfg.Errors.Add("Malformed exclusion entry at line $($ln + 1)")
                    continue
                }
                $k = $Matches[1]
                $v = Unquote-YamlValue $Matches[2]
                if ($currentExcl.Contains($k)) { $currentExcl[$k] = $v }
            } else {
                $cfg.Errors.Add("Invalid syntax inside exclusions at line $($ln + 1): $clean")
            }
            continue
        }

        if ($section -eq 'policy' -and $clean -match '^\s+([A-Za-z_][A-Za-z0-9_-]*):\s*(.*)$') {
            $k = $Matches[1]
            $v = (Unquote-YamlValue $Matches[2]).ToLowerInvariant()
            if ($k -eq 'strict_tools') { $cfg.StrictTools = ($v -eq 'true') }
            elseif ($k -eq 'fail_closed') { $cfg.FailClosed = ($v -ne 'false') }
            elseif ($k -eq 'redact_secrets') { $cfg.RedactSecrets = ($v -ne 'false') }
            continue
        }

        if ($section -eq 'layers' -and $clean -match '^\s+([A-Za-z_][A-Za-z0-9_-]*):\s*(.*)$') {
            $k = $Matches[1]
            $v = (Unquote-YamlValue $Matches[2]).ToLowerInvariant()
            $cfg.LayersRequired[$k] = ($v -eq 'required')
            continue
        }

        if ($section -eq 'scan') {
            if ($clean -match '^\s+ignore_paths:\s*(.*)$') {
                $subSection = 'ignore_paths'
                $sawIgnoreList = $true
                continue
            }
            if ($subSection -eq 'ignore_paths' -and $clean -match '^\s+-\s*(.+)$') {
                $item = Unquote-YamlValue $Matches[1]
                if ($item) { $customIgnore.Add($item) }
                continue
            }
        }
    }

    if ($inExclusions -and $null -ne $currentExcl) {
        $exclIdx++
        Finalize-Excl $currentExcl $exclIdx
    }

    if ($sawIgnoreList -and $customIgnore.Count -gt 0) {
        $cfg.IgnorePaths = $customIgnore
    }

    return [pscustomobject]$cfg
}

function Get-RepoFiles {
    param(
        [string]$Root,
        [string[]]$IgnorePaths
    )
    $rootFull = (Get-Item -LiteralPath $Root -Force).FullName.TrimEnd('\', '/')
    $ignoreSet = @{}
    foreach ($ig in $IgnorePaths) {
        $norm = ($ig -replace '\\', '/').Trim('/').ToLowerInvariant()
        if ($norm) { $ignoreSet[$norm] = $true }
    }

    $files = New-Object System.Collections.Generic.List[object]
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($rootFull)

    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        $entries = @()
        try {
            $entries = Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop
        } catch {
            continue
        }
        foreach ($entry in $entries) {
            $rel = $entry.FullName.Substring($rootFull.Length).TrimStart('\', '/') -replace '\\', '/'
            $relLower = $rel.ToLowerInvariant()
            $nameLower = $entry.Name.ToLowerInvariant()
            if ($entry.PSIsContainer) {
                if ($ignoreSet.ContainsKey($nameLower) -or $ignoreSet.ContainsKey($relLower)) {
                    continue
                }
                $stack.Push($entry.FullName)
            } else {
                if ($ignoreSet.ContainsKey($relLower)) { continue }
                # Skip large binary-like files (> 2 MB) or known binary extensions
                if ($entry.Length -gt 2097152) { continue }
                if ($nameLower -match '\.(jar|war|ear|zip|gz|tar|png|jpe?g|gif|webp|ico|woff2?|ttf|eot|pdf|class|exe|dll|so|dylib|bin)$') {
                    continue
                }
                $files.Add([pscustomobject]@{
                    FullName = $entry.FullName
                    RelPath  = $rel
                })
            }
        }
    }
    return $files
}

function Detect-RepoStack {
    param(
        [string]$Root,
        [string[]]$IgnorePaths
    )
    $files = Get-RepoFiles -Root $Root -IgnorePaths $IgnorePaths
    $adapters = New-Object System.Collections.Generic.List[string]
    $signals = [ordered]@{
        java      = $false
        node      = $false
        frontend  = $false
        database  = $false
        auth      = $false
        docker    = $false
        ci_cd     = $false
    }
    $evidence = [ordered]@{
        java     = @()
        node     = @()
        frontend = @()
        database = @()
        auth     = @()
        docker   = @()
        ci_cd    = @()
    }
    $buildTools = New-Object System.Collections.Generic.List[string]

    foreach ($f in $files) {
        $rel = $f.RelPath
        $leaf = [System.IO.Path]::GetFileName($rel)

        if ($leaf -eq 'pom.xml' -or $leaf -eq 'build.gradle' -or $leaf -eq 'build.gradle.kts') {
            $signals.java = $true
            $evidence.java += $rel
            if ($leaf -eq 'pom.xml' -and -not $buildTools.Contains('maven')) { $buildTools.Add('maven') }
            if ($leaf -like 'build.gradle*' -and -not $buildTools.Contains('gradle')) { $buildTools.Add('gradle') }
            $txt = ''
            try { $txt = [System.IO.File]::ReadAllText($f.FullName) } catch {}
            if ($txt -match 'mssql-jdbc|postgresql|spring-boot-starter-data-jpa|spring-jdbc|com\.h2database|mysql-connector|ojdbc') {
                $signals.database = $true
                $evidence.database += "$rel (dependency)"
            }
            if ($txt -match 'spring-boot-starter-security|jjwt-|spring-boot-starter-oauth2|spring-security-') {
                $signals.auth = $true
                $evidence.auth += "$rel (dependency)"
            }
        }
        elseif ($leaf -eq 'package.json') {
            if (-not $buildTools.Contains('npm')) { $buildTools.Add('npm') }
            $txt = ''
            try { $txt = [System.IO.File]::ReadAllText($f.FullName) } catch {}
            if ($txt -match '"(express|@nestjs/core|@nestjs/platform-express|@nestjs/platform-fastify|fastify|koa)"\s*:') {
                $signals.node = $true
                $evidence.node += $rel
            }
            if ($txt -match '"(react|react-dom|next|@remix-run/react)"\s*:') {
                $signals.frontend = $true
                $evidence.frontend += $rel
            }
            if ($txt -match '"(pg|mssql|tedious|prisma|@prisma/client|typeorm|sequelize|knex|mongoose|better-sqlite3|mysql2)"\s*:') {
                $signals.database = $true
                $evidence.database += "$rel (dependency)"
            }
            if ($txt -match '"(jsonwebtoken|jose|passport|passport-jwt|@nestjs/jwt|@nestjs/passport|bcrypt|bcryptjs|argon2|express-session|next-auth)"\s*:') {
                $signals.auth = $true
                $evidence.auth += "$rel (dependency)"
            }
        }
        elseif ($rel -match '\.(jsx|tsx)$') {
            $signals.frontend = $true
            if ($evidence.frontend.Count -lt 5) { $evidence.frontend += $rel }
        }
        elseif ($rel -match '\.(properties|ya?ml)$' -and $leaf -notmatch '^(security\.config\.ya?ml|package.*\.json)$' -and $rel -notmatch '^\.github/workflows/') {
            $txt = ''
            try { $txt = [System.IO.File]::ReadAllText($f.FullName) } catch {}
            if ($txt -match 'jdbc:(sqlserver|postgresql|mysql|mariadb|oracle|h2):|spring\.datasource\.') {
                $signals.database = $true
                if ($evidence.database.Count -lt 5) { $evidence.database += "$rel (config)" }
            }
            if ($txt -match 'app\.jwt\.|jwt\.secret|spring\.security\.|oauth2\.client') {
                $signals.auth = $true
                if ($evidence.auth.Count -lt 5) { $evidence.auth += "$rel (config)" }
            }
        }
        elseif ($rel -match '\.sql$' -or $leaf -eq 'schema.prisma') {
            $signals.database = $true
            if ($evidence.database.Count -lt 5) { $evidence.database += $rel }
        }
        elseif ($leaf -match '^(Dockerfile|Dockerfile\..+|Containerfile|docker-compose.*\.ya?ml|compose\.ya?ml)$') {
            $signals.docker = $true
            $evidence.docker += $rel
        }
        elseif ($rel -match '^\.github/workflows/[^/]+\.ya?ml$') {
            $signals.ci_cd = $true
            $evidence.ci_cd += $rel
        }
        elseif ($rel -match '\.java$' -and -not $signals.auth) {
            $txt = ''
            try { $txt = [System.IO.File]::ReadAllText($f.FullName) } catch {}
            if ($txt -match 'SecurityFilterChain|@EnableWebSecurity|JwtUtils|OncePerRequestFilter') {
                $signals.auth = $true
                if ($evidence.auth.Count -lt 5) { $evidence.auth += "$rel (source)" }
            }
        }
        elseif ($rel -match '\.(js|mjs|cjs|ts)$' -and -not $signals.auth) {
            $txt = ''
            try { $txt = [System.IO.File]::ReadAllText($f.FullName) } catch {}
            if ($txt -match 'require\([''"](jsonwebtoken|passport|express-session)[''"]\)|from\s+[''"](jsonwebtoken|jose|passport)[''"]') {
                $signals.auth = $true
                if ($evidence.auth.Count -lt 5) { $evidence.auth += "$rel (source)" }
            }
        }
    }

    if ($signals.java)     { $adapters.Add('java-spring-boot') }
    if ($signals.node)     { $adapters.Add('nodejs-express-nestjs') }
    if ($signals.frontend) { $adapters.Add('react') }
    if ($signals.database) { $adapters.Add('sqlserver-postgresql') }
    if ($signals.docker)   { $adapters.Add('docker') }
    if ($signals.ci_cd)    { $adapters.Add('github-actions') }

    $layers = [ordered]@{
        backend        = if ($signals.java -or $signals.node) { 'CONFIGURED' } else { 'NOT_CONFIGURED' }
        frontend       = if ($signals.frontend) { 'CONFIGURED' } else { 'NOT_CONFIGURED' }
        database       = if ($signals.database) { 'CONFIGURED' } else { 'NOT_CONFIGURED' }
        authentication = if ($signals.auth) { 'CONFIGURED' } else { 'NOT_CONFIGURED' }
        docker         = if ($signals.docker) { 'CONFIGURED' } else { 'NOT_CONFIGURED' }
        ci_cd          = if ($signals.ci_cd) { 'CONFIGURED' } else { 'NOT_CONFIGURED' }
    }

    return [pscustomobject]@{
        Files      = $files
        Signals    = [pscustomobject]$signals
        Adapters   = $adapters
        Layers     = [pscustomobject]$layers
        Evidence   = [pscustomobject]$evidence
        BuildTools = $buildTools
    }
}

function Load-SecRules {
    param([string]$Kind)
    $list = New-Object System.Collections.Generic.List[object]
    $lines = Get-Content -LiteralPath $script:RulesFile -Encoding UTF8
    foreach ($line in $lines) {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith('#')) { continue }
        $parts = $t -split '~', 9
        if ($parts.Count -lt 9) { continue }
        if ($parts[0] -ne $Kind) { continue }
        $list.Add([pscustomobject]@{
            Kind        = $parts[0]
            Id          = $parts[1]
            Severity    = $parts[2]
            Flags       = $parts[3]
            PathRegex   = $parts[4]
            Layer       = $parts[5]
            LineRegex   = $parts[6]
            IgnoreRegex = $parts[7]
            Description = $parts[8]
        })
    }
    return $list
}

function Test-LayerEnabled {
    param(
        [string]$Layer,
        $Signals
    )
    switch ($Layer) {
        'any'      { return $true }
        'java'     { return [bool]$Signals.java }
        'node'     { return [bool]$Signals.node }
        'frontend' { return [bool]$Signals.frontend }
        'database' { return [bool]$Signals.database }
        'docker'   { return [bool]$Signals.docker }
        'ci_cd'    { return [bool]$Signals.ci_cd }
        default    { return $true }
    }
}

function Find-MatchingExclusion {
    param(
        [string]$RuleId,
        [string]$RelPath,
        $Exclusions
    )
    $relNorm = $RelPath -replace '\\', '/'
    foreach ($ex in $Exclusions) {
        $idMatch = ($ex.id -eq $RuleId -or $ex.id -eq '*')
        $tNorm = ($ex.target -replace '\\', '/').Trim('/')
        $targetMatch = ($tNorm -eq '*' -or $relNorm -eq $tNorm -or $relNorm.EndsWith("/$tNorm") -or $relNorm -like "*$tNorm*")
        if ($idMatch -and $targetMatch) {
            return $ex
        }
    }
    return $null
}

function Invoke-RuleScan {
    param(
        [string]$Kind,
        $Files,
        $Signals,
        $Exclusions
    )
    $rules = Load-SecRules -Kind $Kind
    $activeFindings = New-Object System.Collections.Generic.List[object]
    $approvedExceptions = New-Object System.Collections.Generic.List[object]

    foreach ($rule in $rules) {
        if (-not (Test-LayerEnabled -Layer $rule.Layer -Signals $Signals)) { continue }
        $opts = [System.Text.RegularExpressions.RegexOptions]::None
        if ($rule.Flags -match 'i') { $opts = $opts -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
        $rxPath = New-Object System.Text.RegularExpressions.Regex($rule.PathRegex, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        $rxLine = New-Object System.Text.RegularExpressions.Regex($rule.LineRegex, $opts)
        $rxIgnore = $null
        if ($rule.IgnoreRegex -ne '-') {
            $rxIgnore = New-Object System.Text.RegularExpressions.Regex($rule.IgnoreRegex, $opts)
        }

        foreach ($file in $Files) {
            if (-not $rxPath.IsMatch($file.RelPath)) { continue }
            if ($rule.Id -eq 'GEN-SEC-005' -and $file.RelPath -match '(?i)(^|/)src/test/|(^|/)__tests__/|\.(test|spec)\.[a-z]+$|Test(s)?\.java$') {
                continue
            }
            $lines = @()
            try {
                $lines = [System.IO.File]::ReadAllLines($file.FullName, [System.Text.Encoding]::UTF8)
            } catch {
                continue
            }
            for ($idx = 0; $idx -lt $lines.Count; $idx++) {
                $line = $lines[$idx]
                if ($rxLine.IsMatch($line)) {
                    if ($null -ne $rxIgnore -and $rxIgnore.IsMatch($line)) { continue }
                    $excl = Find-MatchingExclusion -RuleId $rule.Id -RelPath $file.RelPath -Exclusions $Exclusions
                    $item = [pscustomobject]@{
                        Id          = $rule.Id
                        Severity    = $rule.Severity
                        Path        = $file.RelPath
                        Line        = $idx + 1
                        Description = $rule.Description
                        Detail      = '<REDACTED>'
                    }
                    if ($null -ne $excl) {
                        $approvedExceptions.Add([pscustomobject]@{
                            Finding  = $item
                            Reason   = $excl.reason
                            Approved = $excl.approved_by
                            Expires  = $excl.expires_at
                        })
                    } else {
                        $activeFindings.Add($item)
                    }
                }
            }
        }
    }

    return [pscustomobject]@{
        Findings   = $activeFindings
        Exceptions = $approvedExceptions
    }
}

function Test-RequiredLayers {
    param(
        $Config,
        $Layers
    )
    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($k in $Config.LayersRequired.Keys) {
        if ($Config.LayersRequired[$k]) {
            $val = $Layers.$k
            if ($val -ne 'CONFIGURED') {
                $missing.Add($k)
            }
        }
    }
    return $missing
}
