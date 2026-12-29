param(
    [int]$Port = 8099,
    [int]$ProdPort = 8098
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$jarPath = Join-Path $repoRoot "Spring-Security-JWT\target\spring-security-jwt-0.0.1-SNAPSHOT.jar"
if (-not (Test-Path $jarPath)) {
    Write-Host "[BUILD] Packaged JAR not found; running 'mvn -B -DskipTests package'..."
    Push-Location (Join-Path $repoRoot "Spring-Security-JWT")
    try {
        mvn -B -DskipTests package
        if ($LASTEXITCODE -ne 0) { throw "Maven package failed." }
    } finally {
        Pop-Location
    }
}

$workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("jwt-auth-live-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $workDir -Force | Out-Null
$dbPath = Join-Path $workDir "livedb"
$baseUrl = "http://127.0.0.1:$Port"

# Ephemeral secret & demo passwords generated strictly at runtime (never stored in Git)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
function New-RandomToken {
    param([int]$Bytes = 12)
    $buf = New-Object byte[] $Bytes
    $rng.GetBytes($buf)
    return [Convert]::ToBase64String($buf)
}
$jwtSecret = New-RandomToken -Bytes 32
$attackerPw = "At1#" + (New-RandomToken -Bytes 9)
$victimInitialPw = "Vi1#" + (New-RandomToken -Bytes 9)
$victimRealPw = "Vr2#" + (New-RandomToken -Bytes 9)
$otpVictimPw = "Ot3#" + (New-RandomToken -Bytes 9)
$dummyProdDbPw = "Db4#" + (New-RandomToken -Bytes 9)

$failures = 0
function Assert-Check {
    param([string]$Label, [bool]$Ok, [string]$Detail)
    $state = if ($Ok) { "PASS" } else { "FAIL" }
    Write-Host ("  [{0}] {1} — {2}" -f $state, $Label, $Detail)
    if (-not $Ok) { $script:failures++ }
}

function Invoke-Api {
    param(
        [string]$Method,
        [string]$Path,
        [hashtable]$Body = $null,
        [string]$Token = $null,
        [string]$Ip = $null
    )
    $headers = @{ "Accept" = "application/json" }
    if ($Token) { $headers["Authorization"] = "Bearer $Token" }
    if ($Ip) { $headers["X-Forwarded-For"] = $Ip }
    $params = @{
        Method = $Method
        Uri = "$baseUrl$Path"
        Headers = $headers
        UseBasicParsing = $true
        ErrorAction = "Stop"
    }
    if ($null -ne $Body) {
        $params["ContentType"] = "application/json"
        $params["Body"] = ($Body | ConvertTo-Json -Compress)
    }
    try {
        $resp = Invoke-WebRequest @params
        $json = $null
        try { $json = $resp.Content | ConvertFrom-Json } catch {}
        return [pscustomobject]@{ Status = [int]$resp.StatusCode; RetryAfter = $resp.Headers["Retry-After"]; Json = $json }
    } catch {
        $webResp = $_.Exception.Response
        if ($null -eq $webResp) { throw }
        $reader = New-Object System.IO.StreamReader($webResp.GetResponseStream())
        $raw = $reader.ReadToEnd()
        $json = $null
        try { $json = $raw | ConvertFrom-Json } catch {}
        return [pscustomobject]@{ Status = [int]$webResp.StatusCode; RetryAfter = $webResp.Headers["Retry-After"]; Json = $json }
    }
}

function Start-AuthServer {
    param([string]$LogPrefix)
    $outLog = Join-Path $workDir "$LogPrefix.out.log"
    $errLog = Join-Path $workDir "$LogPrefix.err.log"
    $jdbcUrl = "jdbc:h2:file:" + ($dbPath -replace "\\", "/") + ";DB_CLOSE_DELAY=-1"
    $argsList = @(
        "-jar", "`"$jarPath`"",
        "--spring.profiles.active=dev",
        "--server.port=$Port",
        "`"--DB_URL=$jdbcUrl`"",
        "`"--JWT_SECRET=$jwtSecret`"",
        "--REDIS_ENABLED=false",
        "--TRUST_FORWARDED_HEADERS=true"
    )
    $proc = Start-Process -FilePath "java" -ArgumentList $argsList -RedirectStandardOutput $outLog -RedirectStandardError $errLog -PassThru -WindowStyle Hidden
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        if ($proc.HasExited) {
            throw "Server exited early. Err: $(Get-Content $errLog -Raw -ErrorAction SilentlyContinue)"
        }
        try {
            $h = Invoke-WebRequest -Uri "$baseUrl/actuator/health" -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
            if ($h.StatusCode -eq 200) { return $proc }
        } catch {}
        Start-Sleep -Milliseconds 500
    }
    throw "Server did not become healthy within 60s."
}

$server = $null
try {
    Write-Host "=== Live Security Verification (Standalone JAR, No Redis, H2 File DB) ==="
    $server = Start-AuthServer -LogPrefix "jvm1"
    Write-Host "JVM #1 started (PID=$($server.Id), port=$Port, /actuator/health=200)"

    Write-Host "`n[1] Email Pre-Registration Takeover Defense"
    $s1Signup = Invoke-Api -Method POST -Path "/api/auth/signup" -Ip "203.0.113.11" -Body @{
        id = "squatter1"; email = "realvictim@example.com"; password = $attackerPw
    }
    $s1BadVerify = Invoke-Api -Method POST -Path "/api/auth/verify-account" -Ip "198.51.100.11" -Body @{
        id = "realvictim@example.com"; password = $victimInitialPw; otp = $s1Signup.Json.otp
    }
    $s1NoPw = Invoke-Api -Method POST -Path "/api/auth/verify-account" -Ip "198.51.100.11" -Body @{
        id = "realvictim@example.com"; otp = $s1Signup.Json.otp
    }
    $s1Forgot = Invoke-Api -Method PUT -Path "/api/auth/forgot-password" -Ip "198.51.100.11" -Body @{
        email = "realvictim@example.com"
    }
    $s1Reset = Invoke-Api -Method PUT -Path "/api/auth/reset-password" -Ip "198.51.100.11" -Body @{
        email = "realvictim@example.com"; code = $s1Forgot.Json.otp; newPassword = $victimRealPw
    }
    $s1Attacker = Invoke-Api -Method POST -Path "/api/auth/signin" -Ip "203.0.113.11" -Body @{
        id = "realvictim@example.com"; password = $attackerPw
    }
    $s1Victim = Invoke-Api -Method POST -Path "/api/auth/signin" -Ip "198.51.100.11" -Body @{
        id = "realvictim@example.com"; password = $victimRealPw
    }
    Assert-Check "verify-account rejects wrong password" ($s1BadVerify.Status -eq 401) "HTTP $($s1BadVerify.Status)"
    Assert-Check "verify-account rejects missing password" ($s1NoPw.Status -eq 400) "HTTP $($s1NoPw.Status)"
    Assert-Check "reset-password marks account verified & blocks squatter password" ($s1Reset.Status -eq 200 -and $s1Attacker.Status -eq 401 -and $s1Victim.Status -eq 200) "reset=$($s1Reset.Status), attacker=$($s1Attacker.Status), victim=$($s1Victim.Status)"

    Write-Host "`n[2] Per-(Account + IP) Login Lockout"
    for ($i = 1; $i -le 5; $i++) {
        $wrongAttemptPw = "Wp${i}#" + (New-RandomToken -Bytes 6)
        Invoke-Api -Method POST -Path "/api/auth/signin" -Ip "203.0.113.10" -Body @{
            id = "realvictim@example.com"; password = $wrongAttemptPw
        } | Out-Null
    }
    $s2Blocked = Invoke-Api -Method POST -Path "/api/auth/signin" -Ip "203.0.113.10" -Body @{
        id = "realvictim@example.com"; password = $victimRealPw
    }
    $s2Allowed = Invoke-Api -Method POST -Path "/api/auth/signin" -Ip "198.51.100.20" -Body @{
        id = "realvictim@example.com"; password = $victimRealPw
    }
    Assert-Check "attacker IP locked after 5 failures" ($s2Blocked.Status -eq 429 -and [bool]$s2Blocked.RetryAfter) "HTTP $($s2Blocked.Status), Retry-After=$($s2Blocked.RetryAfter)s"
    Assert-Check "legitimate IP still signs in" ($s2Allowed.Status -eq 200) "HTTP $($s2Allowed.Status)"

    Write-Host "`n[3] Isolated OTP Quotas & Non-Destructive Issuance"
    $s3Signup = Invoke-Api -Method POST -Path "/api/auth/signup" -Ip "198.51.100.60" -Body @{
        id = "otpvictim"; email = "otpvictim@example.com"; password = $otpVictimPw
    }
    $s3ResetIssued = 0
    for ($i = 1; $i -le 6; $i++) {
        $r = Invoke-Api -Method PUT -Path "/api/auth/forgot-password" -Ip "203.0.113.50" -Body @{
            email = "otpvictim@example.com"
        }
        if ($r.Json -and $r.Json.otp) { $s3ResetIssued++ }
    }
    $s3Regen = Invoke-Api -Method PUT -Path "/api/auth/regenerate-otp" -Ip "198.51.100.60" -Body @{
        email = "otpvictim@example.com"
    }
    $s3VerifyFirst = Invoke-Api -Method POST -Path "/api/auth/verify-account" -Ip "198.51.100.60" -Body @{
        id = "otpvictim"; password = $otpVictimPw; otp = $s3Signup.Json.otp
    }
    Assert-Check "RESET quota capped per (purpose, account, IP)" ($s3ResetIssued -eq 5) "issued=$s3ResetIssued/6"
    Assert-Check "VERIFY quota unaffected & first OTP stays valid after regen" ($s3Regen.Status -eq 200 -and [bool]$s3Regen.Json.otp -and $s3VerifyFirst.Status -eq 200) "regen=$($s3Regen.Status), verifyFirst=$($s3VerifyFirst.Status)"

    Write-Host "`n[4] Refresh Token Rotation & Replay Family Revocation"
    $rot1 = Invoke-Api -Method POST -Path "/api/auth/refreshtoken" -Ip "198.51.100.20" -Body @{
        refreshToken = $s2Allowed.Json.refreshToken
    }
    $replay = Invoke-Api -Method POST -Path "/api/auth/refreshtoken" -Ip "203.0.113.99" -Body @{
        refreshToken = $s2Allowed.Json.refreshToken
    }
    $afterReplay = Invoke-Api -Method GET -Path "/users/me" -Token $rot1.Json.accessToken -Ip "198.51.100.20"
    Assert-Check "consumed refresh replay revokes entire session family" ($rot1.Status -eq 200 -and $replay.Status -eq 403 -and $afterReplay.Status -eq 401) "rotate=$($rot1.Status), replay=$($replay.Status), /users/me=$($afterReplay.Status)"

    Write-Host "`n[5] Real JVM Kill & Restart Persistence (No Redis)"
    $fresh = Invoke-Api -Method POST -Path "/api/auth/signin" -Ip "198.51.100.20" -Body @{
        id = "realvictim@example.com"; password = $victimRealPw
    }
    $freshJwt = $fresh.Json.token
    $meBefore = Invoke-Api -Method GET -Path "/users/me" -Token $freshJwt -Ip "198.51.100.20"
    $logout = Invoke-Api -Method POST -Path "/api/auth/logout" -Token $freshJwt -Ip "198.51.100.20"

    $pid1 = $server.Id
    Stop-Process -Id $pid1 -Force
    $server.WaitForExit()
    $server = $null

    $server = Start-AuthServer -LogPrefix "jvm2"
    $meAfterRestart = Invoke-Api -Method GET -Path "/users/me" -Token $freshJwt -Ip "198.51.100.20"
    $tampered = $freshJwt.Substring(0, $freshJwt.Length - 2) + "XX"
    $meTampered = Invoke-Api -Method GET -Path "/users/me" -Token $tampered -Ip "198.51.100.20"
    Assert-Check "empty non-JSON POST /logout revokes JWT" ($meBefore.Status -eq 200 -and $logout.Status -eq 200) "before=$($meBefore.Status), logout=$($logout.Status)"
    Assert-Check "logged-out JWT stays rejected after real JVM restart" ($meAfterRestart.Status -eq 401) "JVM #$pid1 -> JVM #$($server.Id), /users/me=$($meAfterRestart.Status)"
    Assert-Check "tampered JWT signature rejected" ($meTampered.Status -eq 401) "HTTP $($meTampered.Status)"

    Write-Host "`n[6] Production Profile Fail-Fast (SWAGGER_ENABLED=true)"
    $prodOut = Join-Path $workDir "prod.out.log"
    $prodErr = Join-Path $workDir "prod.err.log"
    $prodArgs = @(
        "-jar", "`"$jarPath`"",
        "--spring.profiles.active=prod",
        "--server.port=$ProdPort",
        "--spring.flyway.enabled=false",
        "--spring.jpa.hibernate.ddl-auto=none",
        "--spring.sql.init.mode=never",
        "--spring.datasource.hikari.initialization-fail-timeout=-1",
        "--spring.jpa.properties.hibernate.temp.use_jdbc_metadata_defaults=false",
        "--spring.jpa.database-platform=org.hibernate.dialect.SQLServerDialect",
        "--DB_URL=jdbc:sqlserver://db.internal:1433;databaseName=auth;encrypt=true;trustServerCertificate=false",
        "--DB_USERNAME=auth_app_svc",
        "`"--DB_PASSWORD=$dummyProdDbPw`"",
        "`"--JWT_SECRET=$jwtSecret`"",
        "--CORS_ALLOWED_ORIGINS=https://app.example.com",
        "--MAIL_HOST=smtp.example.com",
        "--SWAGGER_ENABLED=true"
    )
    $prodProc = Start-Process -FilePath "java" -ArgumentList $prodArgs -RedirectStandardOutput $prodOut -RedirectStandardError $prodErr -PassThru -WindowStyle Hidden
    $prodProc.WaitForExit(30000) | Out-Null
    $stopped = $prodProc.HasExited
    if (-not $stopped) { Stop-Process -Id $prodProc.Id -Force }
    $prodLog = (Get-Content $prodOut -Raw -ErrorAction SilentlyContinue) + "`n" + (Get-Content $prodErr -Raw -ErrorAction SilentlyContinue)
    $blockedSwagger = $prodLog -match "Production security fail-fast check failed:.*SWAGGER_ENABLED"
    Assert-Check "prod rejects SWAGGER_ENABLED=true at startup" ($stopped -and $blockedSwagger) "stopped=$stopped, matchedValidator=$blockedSwagger"
} finally {
    if ($null -ne $server -and -not $server.HasExited) {
        Stop-Process -Id $server.Id -Force
        $server.WaitForExit()
    }
    Remove-Item $workDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "`n=== SUMMARY: failures=$failures ==="
if ($failures -gt 0) { exit 1 }
exit 0
