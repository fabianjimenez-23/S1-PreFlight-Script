<#
.SYNOPSIS
    SentinelOne Audit-to-Protect Pre-Flight Workload & Interop Assessment (v2.8 - RemoteOps Console Edition)
.DESCRIPTION
    Read-only diagnostic script for Windows Server workloads prior to transitioning
    SentinelOne Agent from Audit (Detect) to Protect mode.
    - Runs a quiet observation window FIRST to prevent observer-effect CPU spikes.
    - Auto-discovers high-frequency CLI process spawner loops (Sysmon 1, Security 4688, or WMI fallback).
    - Evaluates WMI (Winmgmt) memory pressure, 0x80041032 timeouts, and Event ID 5858 callers.
    - Scans svchost.exe / WmiPrvSE.exe for 3rd-party DLLs co-loaded with S1 InProcessClient64.dll.
    - Measures real-time Non-OS application I/O write operations/sec and computes a Composite Impact Score.
    - Redacts CLI secrets before outputting to console or JSON artifacts.
#>
[CmdletBinding()]
param(
    [int]$ObservationWindowSec = 60,
    [int]$EventLookbackMins = 30,
    [string]$OutputDir = "C:\Temp",
    [string]$AnalyzerReportPath = "",
    [string]$TargetHighlightPattern = "rpa|whitney|mongo|hl7|java|aidoc|lutron|safetr",
    [switch]$SelfTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$TotalSw = [System.Diagnostics.Stopwatch]::StartNew()

# Auto-detect SentinelOne RemoteOps execution context & prevent 60s default timeout kills
$IsRemoteOps = (-not [string]::IsNullOrWhiteSpace($Env:S1_OUTPUT_DIR_PATH)) -or (-not [string]::IsNullOrWhiteSpace($Env:S1_XDR_OUTPUT_FILE_PATH)) -or (-not [string]::IsNullOrWhiteSpace($Env:S1_PACKAGE_DIR_PATH)) -or ($PWD.Path -match '(?i)Sentinel\\RSO')
if ($IsRemoteOps -and -not $PSBoundParameters.ContainsKey('ObservationWindowSec') -and $ObservationWindowSec -ge 50) {
    $ObservationWindowSec = 20
}

# ============================================================================
# 1. HELPER FUNCTIONS: REDACTION & PATH NORMALIZATION
# ============================================================================
function Protect-CommandLine {
    param([AllowNull()][string]$CmdLine)
    if ([string]::IsNullOrWhiteSpace($CmdLine)) { return "" }
    $r = $CmdLine

    # 1. URLs with embedded credentials (scheme://user:pass@host)
    $r = [regex]::Replace($r, '(?i)([a-z][a-z0-9+\-.]*://[^/\s:@]+:)([^@\s/"]+)(@)', '$1<REDACTED_SECRET>$3')

    # 2. PowerShell EncodedCommand flags (-e, -ec, -enc, -EncodedCommand)
    $r = [regex]::Replace($r, '(?i)((?:^|\s)[-/](?:e|ec|enc|encodedcommand)(?:\s+|=|:))(?:"[^"]+"|''[^'']+''|\S+)', '$1<REDACTED_B64>')

    # 3. Key-value, header & switch secrets (supports hyphens like --api-key and schemes like Authorization: Bearer <token>)
    $r = [regex]::Replace($r, '(?i)([-/]{0,2}\b(?:[\w.-]*\.)?(?:password|passwd|pwd|secret|token|auth[-_]?token|apikey|api[-_]?key|access[-_]?key|client[-_]?secret|connectionstring|conn[-_]?str|authorization|bearer|cred|credential|private[-_]?key|passphrase)\b(?:\s*[=:]\s*(?:(?:bearer|basic|token|digest)\s+)?|\s+(?![-/])))(?:"[^"]*"|''[^'']*''|[^\s"'']+)', '$1<REDACTED_SECRET>')

    # 4. Standalone long Base64 / JWT-like blobs (40+ chars)
    $r = [regex]::Replace($r, '(?<=\s|"|'')([A-Za-z0-9+/=_-]{40,})(?=\s|"|''|$)', '<REDACTED_BLOB>')

    return $r
}

function Normalize-LeafName {
    param([AllowNull()][string]$PathOrName)
    if ([string]::IsNullOrWhiteSpace($PathOrName)) { return "unknown" }
    $clean = $PathOrName.Trim('"', '''', ' ')
    try {
        $leaf = [System.IO.Path]::GetFileName($clean)
        if (-not [string]::IsNullOrWhiteSpace($leaf)) { return $leaf }
    } catch {}
    if ($clean -match '([^\\/]+)$') { return $Matches[1] }
    return $clean
}

function ConvertTo-TruncatedLine {
    param([string]$Text, [int]$MaxLen = 98)
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    if ($Text.Length -le $MaxLen) { return $Text }
    return ($Text.Substring(0, $MaxLen - 3) + "...")
}

function Write-Utf8NoBom {
    param([string]$FilePath, [string]$Content)
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($FilePath, $Content, $utf8NoBom)
}

$Script:BrandMetaCache = @{}
function Get-BinaryBrandMetadata {
    param([AllowNull()][string]$ExePath)
    $defaultMeta = @{ Publisher = "Unknown"; ProductName = "Unknown" }
    if ([string]::IsNullOrWhiteSpace($ExePath)) { return $defaultMeta }
    $cleanPath = $ExePath.Trim('"', '''', ' ')
    if ($Script:BrandMetaCache.ContainsKey($cleanPath)) {
        return $Script:BrandMetaCache[$cleanPath]
    }
    $pub = ""
    $prod = ""
    try {
        if (Test-Path -LiteralPath $cleanPath) {
            $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($cleanPath)
            if (-not [string]::IsNullOrWhiteSpace($vi.CompanyName)) { $pub = $vi.CompanyName.Trim() }
            if (-not [string]::IsNullOrWhiteSpace($vi.ProductName)) { $prod = $vi.ProductName.Trim() }
            elseif (-not [string]::IsNullOrWhiteSpace($vi.FileDescription)) { $prod = $vi.FileDescription.Trim() }

            if ([string]::IsNullOrWhiteSpace($pub)) {
                $sig = Get-AuthenticodeSignature -LiteralPath $cleanPath -ErrorAction SilentlyContinue
                if ($sig -and $sig.SignerCertificate -and $sig.SignerCertificate.Subject) {
                    if ($sig.SignerCertificate.Subject -match 'CN=([^,]+)') {
                        $pub = $Matches[1].Trim('"')
                    }
                }
            }
        }
    } catch {}
    if ([string]::IsNullOrWhiteSpace($pub))  { $pub  = "Unsigned / Unknown" }
    if ([string]::IsNullOrWhiteSpace($prod)) { $prod = (Normalize-LeafName $cleanPath) }
    $res = @{ Publisher = $pub; ProductName = $prod }
    $Script:BrandMetaCache[$cleanPath] = $res
    return $res
}

# ============================================================================
# 2. BUILT-IN SELF-TEST MODE (Runs without Elevation)
# ============================================================================
if ($SelfTest) {
    $failCount = 0
    $tests = @(
        @{
            Name = "Preserve -ExecutionPolicy Bypass & Redact -Ddb.password"
            Input = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "java -Ddb.password=SuperSecret999! -jar app.jar"'
            MustContain = @("-ExecutionPolicy Bypass", "-Ddb.password=<REDACTED_SECRET>")
            MustNotContain = @("SuperSecret999!")
        },
        @{
            Name = "Redact URI Credentials"
            Input = 'mongod.exe --uri "mongodb://admin:MyMongoPass123@10.0.0.5:27017/prod"'
            MustContain = @("mongodb://admin:<REDACTED_SECRET>@10.0.0.5:27017/prod")
            MustNotContain = @("MyMongoPass123")
        },
        @{
            Name = "Redact PowerShell -EncodedCommand"
            Input = 'powershell.exe -NoP -NonI -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMA'
            MustContain = @("<REDACTED_B64>")
            MustNotContain = @("SQBFAFgAIAAoAE4AZQB3")
        },
        @{
            Name = "Redact Bearer / API Token"
            Input = 'curl.exe -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" --api-key "SecretKeyABC"'
            MustContain = @("<REDACTED_SECRET>")
            MustNotContain = @("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "SecretKeyABC")
        }
    )

    foreach ($t in $tests) {
        $out = Protect-CommandLine -CmdLine $t.Input
        $ok = $true
        foreach ($mc in $t.MustContain) { if ($out -notlike "*$mc*") { $ok = $false } }
        foreach ($mnc in $t.MustNotContain) { if ($out -like "*$mnc*") { $ok = $false } }
        if ($ok) {
            Write-Output "PASS: $($t.Name)"
        } else {
            Write-Output "FAIL: $($t.Name) -> Output: $out"
            $failCount++
        }
    }

    $leafTest = Normalize-LeafName -PathOrName '"C:\Program Files\Java\jre\bin\java.exe"'
    if ($leafTest -eq "java.exe") {
        Write-Output "PASS: Normalize-LeafName extracted java.exe"
    } else {
        Write-Output "FAIL: Normalize-LeafName -> $leafTest"
        $failCount++
    }

    if ($failCount -eq 0) {
        Write-Output "SELFTEST PASSED (0 failed)"
        exit 0
    } else {
        Write-Output "SELFTEST FAILED ($failCount failed)"
        exit 1
    }
}

# ============================================================================
# 3. ENVIRONMENT, LANGUAGE MODE & PRIVILEGE GUARDS
# ============================================================================
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Output "ERROR: PowerShell is running in $($ExecutionContext.SessionState.LanguageMode) mode. FullLanguage is required."
    exit 1
}

if (-not [Environment]::Is64BitProcess) {
    Write-Output "ERROR: Running in 32-bit PowerShell. Relaunch using 64-bit PowerShell (C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe)."
    exit 1
}

$CurrentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$Principal = New-Object Security.Principal.WindowsPrincipal($CurrentIdentity)
if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Output "ERROR: Administrator / SYSTEM privileges required to inspect process modules and Security/Sysmon logs."
    exit 1
}

$CoverageNotes = New-Object System.Collections.Generic.List[string]
$Findings = New-Object System.Collections.Generic.List[pscustomobject]
$DatasetRows = New-Object System.Collections.Generic.List[pscustomobject]

$Hostname = $Env:COMPUTERNAME
$LogicalCores = [Math]::Max(1, [Environment]::ProcessorCount)
$OsCim = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
$TotalRamMB = if ($OsCim) { [math]::Round($OsCim.TotalVisibleMemorySize / 1024.0, 0) } else { 0 }
$FreeRamPct = if ($OsCim -and $OsCim.TotalVisibleMemorySize -gt 0) {
    [math]::Round(($OsCim.FreePhysicalMemory / $OsCim.TotalVisibleMemorySize) * 100.0, 1)
} else { 0.0 }

# ============================================================================
# 4. CHECK 0: SENTINELONE AGENT VERSION DISCOVERY
# ============================================================================
$S1Version = "not_found"

$S1Dirs = @(Get-ChildItem -Path "C:\Program Files\SentinelOne\Sentinel Agent*" -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
if ($S1Dirs.Count -gt 0) {
    $S1Dir = $S1Dirs[0].FullName
    if ($S1Dirs[0].Name -match '(\d+\.\d+\.\d+\.\d+)') {
        $S1Version = "v$($Matches[1])"
    } else {
        $AgentExe = Join-Path $S1Dir "SentinelAgent.exe"
        if (Test-Path -LiteralPath $AgentExe) {
            try {
                $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($AgentExe)
                if ($vi.FileVersion -match '(\d+\.\d+\.\d+\.\d+)') { $S1Version = "v$($Matches[1])" }
            } catch {}
        }
    }
} else {
    $CoverageNotes.Add("S1 folder not found")
}

# ============================================================================
# 5. CHECK 1: QUIET OBSERVATION WINDOW FIRST (NO HEAVY PARSING DURING WINDOW)
# ============================================================================
$UseWmiFallback = $false
$ProcessLogSource = "None"
$SysmonAvailable = $false
$Sec4688Available = $false

try {
    $null = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1 } -MaxEvents 1 -ErrorAction Stop
    $SysmonAvailable = $true
    $ProcessLogSource = "Sysmon 1"
} catch {
    try {
        $null = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688 } -MaxEvents 1 -ErrorAction Stop
        $Sec4688Available = $true
        $ProcessLogSource = "Security 4688"
    } catch {
        $UseWmiFallback = $true
        $ProcessLogSource = "WMI Trace (${ObservationWindowSec}s Fallback)"
    }
}

$WmiSubId = "S1PreFlight_ProcStart_" + [guid]::NewGuid().ToString("N")
if ($UseWmiFallback) {
    try {
        Register-CimIndicationEvent -ClassName Win32_ProcessStartTrace -SourceIdentifier $WmiSubId -ErrorAction Stop | Out-Null
    } catch {
        $CoverageNotes.Add("WMI ProcessStartTrace failed")
    }
}

# T0 Process & I/O Snapshot (Fast in-memory table before quiet window)
$T0Procs = @{}
foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
    try {
        $T0Procs[$p.Id] = @{
            Name = $p.ProcessName
            CpuSec = if ($null -ne $p.CPU) { [double]$p.CPU } else { 0.0 }
            StartTime = try { $p.StartTime } catch { $null }
        }
    } catch {}
}

$T0CimIo = @{}
foreach ($cp in @(Get-CimInstance -ClassName Win32_Process -Property ProcessId, Name, ExecutablePath, CommandLine, WriteOperationCount, WriteTransferCount, CreationDate -ErrorAction SilentlyContinue)) {
    $T0CimIo[[int]$cp.ProcessId] = @{
        WriteOps = [uint64]($cp.WriteOperationCount | ForEach-Object { if ($null -ne $_) { $_ } else { 0 } })
        WriteBytes = [uint64]($cp.WriteTransferCount | ForEach-Object { if ($null -ne $_) { $_ } else { 0 } })
        ExecutablePath = $cp.ExecutablePath
        CommandLine = $cp.CommandLine
        CreationDate = $cp.CreationDate
    }
}

$WindowSw = [System.Diagnostics.Stopwatch]::StartNew()
$S1CpuSamples = New-Object System.Collections.Generic.List[double]
$SysCpuSamples = New-Object System.Collections.Generic.List[double]
$S1MemPeakMB = 0.0

$SampleIntervalSec = 5
$Iterations = [Math]::Max(1, [int][Math]::Ceiling($ObservationWindowSec / [double]$SampleIntervalSec))

$PrevS1Cpu = 0.0
foreach ($s1p in @(Get-Process -Name "SentinelAgent*", "SentinelServiceHost*", "SentinelStaticEngine*", "SentinelHelperService*" -ErrorAction SilentlyContinue)) {
    if ($null -ne $s1p.CPU) { $PrevS1Cpu += [double]$s1p.CPU }
}
$PrevSampleElapsed = $WindowSw.Elapsed.TotalSeconds

for ($i = 1; $i -le $Iterations; $i++) {
    $SleepSec = [Math]::Min($SampleIntervalSec, [Math]::Max(1, [int]($ObservationWindowSec - $WindowSw.Elapsed.TotalSeconds)))
    if ($SleepSec -gt 0) { Start-Sleep -Seconds $SleepSec }

    $NowElapsed = $WindowSw.Elapsed.TotalSeconds
    $DeltaTime = [Math]::Max(0.5, ($NowElapsed - $PrevSampleElapsed))
    $PrevSampleElapsed = $NowElapsed

    $CurS1Cpu = 0.0
    $CurS1MemBytes = 0L
    foreach ($s1p in @(Get-Process -Name "SentinelAgent*", "SentinelServiceHost*", "SentinelStaticEngine*", "SentinelHelperService*" -ErrorAction SilentlyContinue)) {
        if ($null -ne $s1p.CPU) { $CurS1Cpu += [double]$s1p.CPU }
        $CurS1MemBytes += $s1p.WorkingSet64
    }
    $CurS1MemMB = [math]::Round($CurS1MemBytes / 1MB, 0)
    if ($CurS1MemMB -gt $S1MemPeakMB) { $S1MemPeakMB = $CurS1MemMB }

    $DeltaS1Cpu = [Math]::Max(0.0, ($CurS1Cpu - $PrevS1Cpu))
    $PrevS1Cpu = $CurS1Cpu
    $S1Pct = [Math]::Min(100.0, [math]::Round(($DeltaS1Cpu / ($DeltaTime * $LogicalCores)) * 100.0, 2))
    $S1CpuSamples.Add($S1Pct)

    try {
        $cpuLoad = @(Get-CimInstance -ClassName Win32_Processor -Property LoadPercentage -ErrorAction SilentlyContinue | Measure-Object -Property LoadPercentage -Average).Average
        if ($null -ne $cpuLoad) { $SysCpuSamples.Add([double]$cpuLoad) }
    } catch {}

    if ($WindowSw.Elapsed.TotalSeconds -ge $ObservationWindowSec) { break }
}

$WindowSw.Stop()
$ElapsedCpuSec = [Math]::Max(1.0, $WindowSw.Elapsed.TotalSeconds)

# T1 Process & I/O Snapshot immediately as window closes
$T1Procs = @{}
foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
    try {
        $T1Procs[$p.Id] = @{
            Name = $p.ProcessName
            CpuSec = if ($null -ne $p.CPU) { [double]$p.CPU } else { 0.0 }
            WorkingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 1)
            StartTime = try { $p.StartTime } catch { $null }
        }
    } catch {}
}

$T1CimIo = @{}
foreach ($cp in @(Get-CimInstance -ClassName Win32_Process -Property ProcessId, Name, ExecutablePath, CommandLine, WriteOperationCount, WriteTransferCount, CreationDate -ErrorAction SilentlyContinue)) {
    $T1CimIo[[int]$cp.ProcessId] = @{
        Name = $cp.Name
        WriteOps = [uint64]($cp.WriteOperationCount | ForEach-Object { if ($null -ne $_) { $_ } else { 0 } })
        WriteBytes = [uint64]($cp.WriteTransferCount | ForEach-Object { if ($null -ne $_) { $_ } else { 0 } })
        ExecutablePath = $cp.ExecutablePath
        CommandLine = $cp.CommandLine
        CreationDate = $cp.CreationDate
    }
}

$S1CpuAvg = if ($S1CpuSamples.Count -gt 0) { [math]::Round(($S1CpuSamples | Measure-Object -Average).Average, 2) } else { 0.0 }
$S1CpuPeak = if ($S1CpuSamples.Count -gt 0) { [math]::Round(($S1CpuSamples | Measure-Object -Maximum).Maximum, 2) } else { 0.0 }
$SysCpuAvg = if ($SysCpuSamples.Count -gt 0) { [math]::Round(($SysCpuSamples | Measure-Object -Average).Average, 1) } else { 0.0 }
$SysCpuPeak = if ($SysCpuSamples.Count -gt 0) { [math]::Round(($SysCpuSamples | Measure-Object -Maximum).Maximum, 1) } else { 0.0 }

# ============================================================================
# 6. CHECK 2: HIGH-FREQUENCY PROCESS SPAWNER LOOP DETECTION
# ============================================================================
$SpawnRecords = New-Object System.Collections.Generic.List[pscustomobject]
$CutoffTime = (Get-Date).AddMinutes(-$EventLookbackMins)
$EffectiveSpanMins = [double]$EventLookbackMins

if ($SysmonAvailable -or $Sec4688Available) {
    $TargetLog = if ($SysmonAvailable) { 'Microsoft-Windows-Sysmon/Operational' } else { 'Security' }
    $TargetId  = if ($SysmonAvailable) { 1 } else { 4688 }

    try {
        $RawEvents = @(Get-WinEvent -FilterHashtable @{ LogName = $TargetLog; Id = $TargetId; StartTime = $CutoffTime } -MaxEvents 6000 -ErrorAction SilentlyContinue)
        if ($RawEvents.Count -gt 0) {
            $OldestEvt = $RawEvents[$RawEvents.Count - 1].TimeCreated
            $SpanMins = ((Get-Date) - $OldestEvt).TotalMinutes
            $EffectiveSpanMins = [math]::Max(1.0, [math]::Min([double]$EventLookbackMins, [math]::Round($SpanMins, 1)))

            $FieldMap = @{}
            $FirstXml = [xml]$RawEvents[0].ToXml()
            $idx = 0
            foreach ($d in $FirstXml.Event.EventData.Data) {
                if ($null -ne $d.Name) { $FieldMap[$d.Name] = $idx }
                $idx++
            }

            foreach ($ev in $RawEvents) {
                $props = $ev.Properties
                $parentRaw = ""
                $childRaw  = ""
                $cmdRaw    = ""

                if ($SysmonAvailable) {
                    if ($FieldMap.ContainsKey('ParentImage') -and $props.Count -gt $FieldMap['ParentImage']) { $parentRaw = [string]$props[$FieldMap['ParentImage']].Value }
                    if ($FieldMap.ContainsKey('Image') -and $props.Count -gt $FieldMap['Image']) { $childRaw = [string]$props[$FieldMap['Image']].Value }
                    if ($FieldMap.ContainsKey('CommandLine') -and $props.Count -gt $FieldMap['CommandLine']) { $cmdRaw = [string]$props[$FieldMap['CommandLine']].Value }
                } else {
                    if ($FieldMap.ContainsKey('ParentProcessName') -and $props.Count -gt $FieldMap['ParentProcessName']) { $parentRaw = [string]$props[$FieldMap['ParentProcessName']].Value }
                    if ($FieldMap.ContainsKey('NewProcessName') -and $props.Count -gt $FieldMap['NewProcessName']) { $childRaw = [string]$props[$FieldMap['NewProcessName']].Value }
                    if ($FieldMap.ContainsKey('CommandLine') -and $props.Count -gt $FieldMap['CommandLine']) { $cmdRaw = [string]$props[$FieldMap['CommandLine']].Value }
                }

                $childLeaf  = (Normalize-LeafName $childRaw).ToLowerInvariant()
                if ($childLeaf -eq "conhost.exe" -or $childLeaf -eq "unknown") { continue }
                $parentLeaf = (Normalize-LeafName $parentRaw).ToLowerInvariant()

                $SpawnRecords.Add([pscustomobject]@{
                    TimeBucket = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm")
                    ParentLeaf = $parentLeaf
                    ParentPath = $parentRaw
                    ChildLeaf  = $childLeaf
                    ChildPath  = $childRaw
                    RedactedCmd = Protect-CommandLine -CmdLine $cmdRaw
                })
            }
        }
    } catch {
        $CoverageNotes.Add("Event log read partial")
    }
} elseif ($UseWmiFallback) {
    $EffectiveSpanMins = [math]::Max(0.25, ($ElapsedCpuSec / 60.0))
    $PidNameMap = @{}
    foreach ($k in $T0CimIo.Keys) { $PidNameMap[$k] = Normalize-LeafName $T0CimIo[$k].ExecutablePath }
    foreach ($k in $T1CimIo.Keys) { $PidNameMap[$k] = Normalize-LeafName $T1CimIo[$k].Name }

    $WmiEvts = @(Get-Event -SourceIdentifier $WmiSubId -ErrorAction SilentlyContinue)
    foreach ($we in $WmiEvts) {
        $srcArgs = $we.SourceEventArgs.NewEvent
        if ($null -ne $srcArgs) {
            $cLeaf = (Normalize-LeafName ([string]$srcArgs.ProcessName)).ToLowerInvariant()
            if ($cLeaf -eq "conhost.exe" -or $cLeaf -eq "unknown") { continue }
            $pPid = [int]$srcArgs.ParentProcessID
            $pLeaf = if ($PidNameMap.ContainsKey($pPid)) { $PidNameMap[$pPid].ToLowerInvariant() } elseif ($T1Procs.ContainsKey($pPid)) { ($T1Procs[$pPid].Name + ".exe").ToLowerInvariant() } else { "pid_$pPid" }

            $SpawnRecords.Add([pscustomobject]@{
                TimeBucket = $we.TimeGenerated.ToString("yyyy-MM-dd HH:mm")
                ParentLeaf = $pLeaf
                ParentPath = $pLeaf
                ChildLeaf  = $cLeaf
                ChildPath  = $cLeaf
                RedactedCmd = "<WMI Trace Fallback>"
            })
        }
    }
    Unregister-Event -SourceIdentifier $WmiSubId -ErrorAction SilentlyContinue
    Remove-Event -SourceIdentifier $WmiSubId -ErrorAction SilentlyContinue
}

$SpawnerLoops = New-Object System.Collections.Generic.List[pscustomobject]
$ParentSpawnSummary = @{}

if ($SpawnRecords.Count -gt 0) {
    $GroupedPairs = $SpawnRecords | Group-Object -Property ParentLeaf, ChildLeaf
    foreach ($g in $GroupedPairs) {
        $totalCount = $g.Count
        $sustainedRate = [math]::Round($totalCount / $EffectiveSpanMins, 1)
        $minBuckets = @($g.Group | Group-Object -Property TimeBucket)
        $peakPerMin = [int](($minBuckets | Measure-Object -Property Count -Maximum).Maximum)
        $burstMins  = @($minBuckets | Where-Object { $_.Count -ge 12 }).Count

        $pName = $g.Group[0].ParentLeaf
        $cName = $g.Group[0].ChildLeaf

        if (-not $ParentSpawnSummary.ContainsKey($pName)) {
            $ParentSpawnSummary[$pName] = @{ SustainedRate = 0.0; PeakRate = 0 }
        }
        $ParentSpawnSummary[$pName].SustainedRate += $sustainedRate
        if ($peakPerMin -gt $ParentSpawnSummary[$pName].PeakRate) {
            $ParentSpawnSummary[$pName].PeakRate = $peakPerMin
        }

        if ($sustainedRate -ge 6.0 -or ($peakPerMin -ge 12 -and $burstMins -ge 3) -or ($EffectiveSpanMins -lt 2.0 -and $peakPerMin -ge 8)) {
            $topCmdGroup = @($g.Group | Group-Object -Property RedactedCmd | Sort-Object Count -Descending)[0]
            $topCmdStr = if ($null -ne $topCmdGroup -and -not [string]::IsNullOrWhiteSpace($topCmdGroup.Name)) {
                "$($topCmdGroup.Name) (x$($topCmdGroup.Count))"
            } else { "<none>" }

            $sev = if ($sustainedRate -ge 10.0 -or $peakPerMin -ge 10) { "HIGH" } else { "MEDIUM" }
            $spanLabel = [math]::Round($EffectiveSpanMins, 1)

            $loopObj = [pscustomobject]@{
                Severity       = $sev
                ParentProcess  = $pName
                ChildProcess   = $cName
                TotalSpawns    = $totalCount
                SpanMins       = $spanLabel
                SustainedPerMin= $sustainedRate
                PeakPerMin     = $peakPerMin
                BurstMins      = $burstMins
                TopCommand     = $topCmdStr
                Guidance       = "Tier 3 - Refactor polling/spawner loop. Do NOT apply Extended child-process exclusions on $pName."
            }
            $SpawnerLoops.Add($loopObj)

            $Findings.Add([pscustomobject]@{
                Severity = $sev
                Category = "ProcessSpawnerLoop"
                Headline = "$pName -> $cName $sustainedRate/min (peak $peakPerMin, burstMins $burstMins) x$totalCount/${spanLabel}m"
                Detail   = "cmd: $topCmdStr"
            })

            $DatasetRows.Add([pscustomobject]@{
                TimestampUtc = (Get-Date).ToUniversalTime().ToString("o")
                Hostname     = $Hostname
                RecordType   = "SpawnerLoop"
                Severity     = $sev
                Subject      = "$pName -> $cName"
                MetricValue  = $sustainedRate
                MetricUnit   = "spawns_per_min"
                Detail       = $topCmdStr
            })
        }
    }
}

# ============================================================================
# 7. CHECK 3: WMI PRESSURE & EVENT ID 5858 CALLER ATTRIBUTION
# ============================================================================
$WmiMemTotalMB = 0.0
foreach ($wp in @(Get-Process -Name "WmiPrvSE" -ErrorAction SilentlyContinue)) {
    $WmiMemTotalMB += ($wp.WorkingSet64 / 1MB)
}
$WmiMemTotalMB = [math]::Round($WmiMemTotalMB, 1)

$WmiWinmgmtMemMB = 0.0
$WinmgmtSvcCim = Get-CimInstance -ClassName Win32_Service -Filter "Name='Winmgmt'" -Property ProcessId -ErrorAction SilentlyContinue
if ($WinmgmtSvcCim -and $WinmgmtSvcCim.ProcessId -gt 0) {
    $wmProc = Get-Process -Id $WinmgmtSvcCim.ProcessId -ErrorAction SilentlyContinue
    if ($wmProc) { $WmiWinmgmtMemMB = [math]::Round($wmProc.WorkingSet64 / 1MB, 1) }
}

$WmiCancelledCount = 0
$WmiNtLogEventCount = 0
$WmiCallerCounts = @{}

try {
    $WmiCutoff = (Get-Date).AddMinutes(-15)
    $WmiEvts = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-WMI-Activity/Operational'; Id = 5858; StartTime = $WmiCutoff } -MaxEvents 1000 -ErrorAction SilentlyContinue)
    foreach ($we in $WmiEvts) {
        $xmlStr = $we.ToXml()
        if ($xmlStr -match '0x80041032') { $WmiCancelledCount++ }
        if ($xmlStr -match '(?i)Win32_NTLogEvent') { $WmiNtLogEventCount++ }

        $clientMach = "Local"
        $userAcct   = "Unknown"
        if ($xmlStr -match '<ClientMachine>([^<]+)</ClientMachine>') { $clientMach = $Matches[1].Trim() }
        if ($xmlStr -match '<User>([^<]+)</User>') { $userAcct = $Matches[1].Trim() }

        $callerKey = "$clientMach | $userAcct"
        if (-not $WmiCallerCounts.ContainsKey($callerKey)) { $WmiCallerCounts[$callerKey] = 0 }
        $WmiCallerCounts[$callerKey]++
    }
} catch {}

$TopWmiCaller = "none"
if ($WmiCallerCounts.Count -gt 0) {
    $topEntry = $WmiCallerCounts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1
    $TopWmiCaller = "$($topEntry.Key) (ID 5858)"
}

if ($WmiWinmgmtMemMB -ge 1024 -or $WmiMemTotalMB -ge 1536) {
    $Findings.Add([pscustomobject]@{
        Severity = "HIGH"
        Category = "WmiMemoryPressure"
        Headline = "WMI memory pressure: Winmgmt=${WmiWinmgmtMemMB}MB, WmiPrvSE_Total=${WmiMemTotalMB}MB"
        Detail   = "Top caller: $TopWmiCaller"
    })
}

if ($WmiCancelledCount -ge 10 -or $WmiNtLogEventCount -gt 0) {
    $wmiSev = if ($WmiCancelledCount -ge 50 -or $WmiNtLogEventCount -ge 5) { "HIGH" } else { "MEDIUM" }
    $Findings.Add([pscustomobject]@{
        Severity = $wmiSev
        Category = "WmiQueryChurn"
        Headline = "WMI 0x80041032 (WBEM_E_CALL_CANCELLED) errors ($WmiCancelledCount in 15m)"
        Detail   = "Top caller: $TopWmiCaller"
    })
    $DatasetRows.Add([pscustomobject]@{
        TimestampUtc = (Get-Date).ToUniversalTime().ToString("o")
        Hostname     = $Hostname
        RecordType   = "WmiError5858"
        Severity     = $wmiSev
        Subject      = "WBEM_E_CALL_CANCELLED_0x80041032"
        MetricValue  = $WmiCancelledCount
        MetricUnit   = "errors_15m"
        Detail       = $TopWmiCaller
    })
}

# ============================================================================
# 8. CHECK 4: CO-LOADED 3RD-PARTY DLLs & MINIFILTER DRIVER ALTITUDES
# ============================================================================
$CoLoadedDllCounts = @{}
$SvchostInspected = 0
$SvchostAccessDenied = 0

foreach ($sp in @(Get-Process -Name "svchost", "WmiPrvSE" -ErrorAction SilentlyContinue)) {
    try {
        $mods = $sp.Modules
        $SvchostInspected++
        $hasS1Hook = $false
        $thirdPartyMods = New-Object System.Collections.Generic.List[string]

        foreach ($m in $mods) {
            $mFile = $m.FileName
            if ([string]::IsNullOrWhiteSpace($mFile)) { continue }
            if ($mFile -match '(?i)InProcessClient(64|32)?\.dll$') {
                $hasS1Hook = $true
                continue
            }
            if ($mFile -notmatch '(?i)^C:\\Windows\\') {
                $comp = try { $m.FileVersionInfo.CompanyName } catch { "" }
                if ($comp -notmatch '(?i)Microsoft|SentinelOne') {
                    $thirdPartyMods.Add((Normalize-LeafName $mFile))
                }
            }
        }

        if ($hasS1Hook -and $thirdPartyMods.Count -gt 0) {
            foreach ($dllName in ($thirdPartyMods | Select-Object -Unique)) {
                if (-not $CoLoadedDllCounts.ContainsKey($dllName)) { $CoLoadedDllCounts[$dllName] = 0 }
                $CoLoadedDllCounts[$dllName]++
            }
        }
    } catch {
        $SvchostAccessDenied++
    }
}

$CoLoadedSummaryList = New-Object System.Collections.Generic.List[string]
foreach ($kv in ($CoLoadedDllCounts.GetEnumerator() | Sort-Object Value -Descending)) {
    $CoLoadedSummaryList.Add("$($kv.Key)($($kv.Value) procs)")
    $Findings.Add([pscustomobject]@{
        Severity = "MEDIUM"
        Category = "InteropCoLoadedDll"
        Headline = "3rd-party DLL $($kv.Key) co-loaded with S1 InProcessClient in $($kv.Value) svchost/WmiPrvSE procs"
        Detail   = "Informational evidence for hook contention review (do NOT create a DLL path exclusion)"
    })
}

# Minifilter Driver Scan via fltmc + Publisher Verification
$ThirdPartyFilters = New-Object System.Collections.Generic.List[string]
try {
    $fltLines = @(& fltmc.exe filters 2>$null)
    $drvServices = @{}
    foreach ($ds in @(Get-CimInstance -ClassName Win32_SystemDriver -Property Name, PathName -ErrorAction SilentlyContinue)) {
        $drvServices[$ds.Name.ToLowerInvariant()] = $ds.PathName
    }

    foreach ($line in $fltLines) {
        if ($line -match '^\s*([A-Za-z0-9_\-]+)\s+\d+\s+(\d+(?:\.\d+)?)\s+\d+') {
            $fName = $Matches[1]
            $fAlt  = $Matches[2]
            if ($fName -match '(?i)^Sentinel') { continue }

            $isMicrosoft = $false
            $fKey = $fName.ToLowerInvariant()
            $sysPath = if ($drvServices.ContainsKey($fKey)) { $drvServices[$fKey] } else { "C:\Windows\System32\drivers\$fName.sys" }
            $sysPath = $sysPath -replace '^\\\?\?\\', '' -replace '(?i)^\\SystemRoot', 'C:\Windows'

            if (Test-Path -LiteralPath $sysPath) {
                try {
                    $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($sysPath)
                    if ($vi.CompanyName -match '(?i)Microsoft') { $isMicrosoft = $true }
                } catch {}
            } else {
                if ($fName -match '(?i)^(WdFilter|wcifs|CldFlt|FileCrypt|luafv|npsvctrig|Wof|FileInfo|bindflt|storqosflt|mssecflt|CsvFlt|CsvNS|dfsrro)$') {
                    $isMicrosoft = $true
                }
            }

            if (-not $isMicrosoft) {
                $ThirdPartyFilters.Add("$fName($fAlt)")
            }
        }
    }
} catch {}

## ============================================================================
# 9. CHECK 5: NON-OS APP I/O WRITE CHURN, BRAND METADATA & COMPOSITE IMPACT
# ============================================================================
$AppImpactList = New-Object System.Collections.Generic.List[pscustomobject]
$TargetedDeepDive = New-Object System.Collections.Generic.List[pscustomobject]

$PerPidRanking = New-Object System.Collections.Generic.List[pscustomobject]
foreach ($pidKey in $T1CimIo.Keys) {
    $t1Info = $T1CimIo[$pidKey]
    $exePath = [string]$t1Info.ExecutablePath
    $procName = Normalize-LeafName $(if (-not [string]::IsNullOrWhiteSpace($exePath)) { $exePath } else { $t1Info.Name })

    $s1Hooked = $false
    try {
        $liveP = Get-Process -Id $pidKey -ErrorAction SilentlyContinue
        if ($liveP) {
            foreach ($m in $liveP.Modules) {
                if ($m.FileName -match '(?i)InProcessClient') { $s1Hooked = $true; break }
            }
        }
    } catch {}

    if ($procName -match "(?i)($TargetHighlightPattern)" -or $exePath -match "(?i)($TargetHighlightPattern)" -or ([string]$t1Info.CommandLine) -match "(?i)($TargetHighlightPattern)") {
        $TargetedDeepDive.Add([pscustomobject]@{
            ProcessName         = $procName
            PID                 = $pidKey
            ExecutablePath      = $exePath
            RedactedCommandLine = Protect-CommandLine -CmdLine ([string]$t1Info.CommandLine)
            S1DllInjected       = $s1Hooked
        })
    }

    if ([string]::IsNullOrWhiteSpace($exePath)) { continue }
    if ($exePath -match '(?i)^C:\\Windows\\') { continue }
    if ($exePath -match '(?i)SentinelOne') { continue }

    $deltaWriteOps = 0.0
    $deltaWriteBytes = 0.0
    $deltaCpuSec = 0.0
    $workingSetMB = 0.0

    if ($T0CimIo.ContainsKey($pidKey) -and $T0CimIo[$pidKey].CreationDate -eq $t1Info.CreationDate) {
        if ($t1Info.WriteOps -ge $T0CimIo[$pidKey].WriteOps) {
            $deltaWriteOps = [double]($t1Info.WriteOps - $T0CimIo[$pidKey].WriteOps)
        }
        if ($t1Info.WriteBytes -ge $T0CimIo[$pidKey].WriteBytes) {
            $deltaWriteBytes = [double]($t1Info.WriteBytes - $T0CimIo[$pidKey].WriteBytes)
        }
    }
    if ($T1Procs.ContainsKey($pidKey)) {
        $workingSetMB = [double]$T1Procs[$pidKey].WorkingSetMB
        if ($T0Procs.ContainsKey($pidKey)) {
            $deltaCpuSec = [Math]::Max(0.0, ($T1Procs[$pidKey].CpuSec - $T0Procs[$pidKey].CpuSec))
        }
    }

    $writeOpsPerSec = [math]::Round($deltaWriteOps / $ElapsedCpuSec, 1)
    $writeMBPerSec  = [math]::Round(($deltaWriteBytes / 1MB) / $ElapsedCpuSec, 2)
    $procCpuPct     = [math]::Round(($deltaCpuSec / ($ElapsedCpuSec * $LogicalCores)) * 100.0, 2)

    $PerPidRanking.Add([pscustomobject]@{
        ProcessName    = $procName
        PID            = $pidKey
        ExecutablePath = $exePath
        WriteOpsPerSec = $writeOpsPerSec
        WriteMBPerSec  = $writeMBPerSec
        CpuPct         = $procCpuPct
        WorkingSetMB   = $workingSetMB
        S1DllInjected  = $s1Hooked
    })
}

$GroupedApps = $PerPidRanking | Group-Object -Property ProcessName
foreach ($ga in $GroupedApps) {
    $appName = $ga.Name
    $appKeyLower = $appName.ToLowerInvariant()
    $sumWriteOps = [math]::Round(($ga.Group | Measure-Object -Property WriteOpsPerSec -Sum).Sum, 1)
    $sumWriteMB  = [math]::Round(($ga.Group | Measure-Object -Property WriteMBPerSec -Sum).Sum, 2)
    $sumCpuPct   = [math]::Round(($ga.Group | Measure-Object -Property CpuPct -Sum).Sum, 2)
    $sumMemMB    = [math]::Round(($ga.Group | Measure-Object -Property WorkingSetMB -Sum).Sum, 1)
    $anyHooked   = @($ga.Group | Where-Object { $_.S1DllInjected }).Count -gt 0
    $samplePath  = $ga.Group[0].ExecutablePath

    $brandMeta   = Get-BinaryBrandMetadata -ExePath $samplePath
    $publisher   = $brandMeta.Publisher
    $productName = $brandMeta.ProductName

    $installDir  = try { [System.IO.Path]::GetDirectoryName($samplePath) + "\" } catch { $samplePath }

    $spawnSustained = if ($ParentSpawnSummary.ContainsKey($appKeyLower)) { $ParentSpawnSummary[$appKeyLower].SustainedRate } else { 0.0 }
    $spawnPeak      = if ($ParentSpawnSummary.ContainsKey($appKeyLower)) { $ParentSpawnSummary[$appKeyLower].PeakRate } else { 0 }

    $impactScore = [math]::Round(($spawnSustained * 5.0) + ($spawnPeak * 2.0) + ($sumWriteOps * 0.2) + ($sumCpuPct * 2.0) + [Math]::Min(5.0, ($sumMemMB * 0.005)), 1)

    $recMode = if ($spawnSustained -ge 6.0 -or $spawnPeak -ge 12) {
        "Tier 3 - Refactor Spawner Loop (Do NOT use Extended)"
    } elseif ($spawnSustained -gt 0 -or $spawnPeak -gt 0) {
        "Performance Focus - Extended (Subfolders + Children)"
    } elseif ($sumWriteOps -ge 50.0 -or $sumCpuPct -ge 1.0 -or $anyHooked) {
        "Performance Focus (Subfolders)"
    } else {
        "Monitor in Pilot (Low Activity)"
    }

    $AppImpactList.Add([pscustomobject]@{
        BrandPublisher           = $publisher
        ProductName              = $productName
        ProcessName              = $appName
        ExecutablePath           = $samplePath
        InstanceCount            = $ga.Count
        ChildSpawnsPerMin        = $spawnSustained
        PeakChildSpawnsPerMin    = $spawnPeak
        WriteOpsPerSec           = $sumWriteOps
        WriteMBPerSec            = $sumWriteMB
        CpuPct                   = $sumCpuPct
        WorkingSetMB             = $sumMemMB
        S1DllInjected            = $anyHooked
        ImpactScore              = $impactScore
        SuggestedExclusionFolder = $installDir
        SuggestedExclusionMode   = $recMode
    })

    if ($sumWriteOps -ge 150.0 -or $sumWriteMB -ge 10.0) {
        $ioSev = if ($sumWriteOps -ge 1500.0 -or $sumWriteMB -ge 50.0) { "HIGH" } else { "MEDIUM" }
        $Findings.Add([pscustomobject]@{
            Severity = $ioSev
            Category = "HighIoWriteChurn"
            Headline = "I/O writes (file+pipe+network): $appName ($publisher) $sumWriteOps ops/s ($sumWriteMB MB/s)"
            Detail   = "path: $samplePath"
        })
        $DatasetRows.Add([pscustomobject]@{
            TimestampUtc = (Get-Date).ToUniversalTime().ToString("o")
            Hostname     = $Hostname
            RecordType   = "HighIoWriteApp"
            Severity     = $ioSev
            Subject      = "$publisher | $appName"
            MetricValue  = $sumWriteOps
            MetricUnit   = "write_ops_per_sec"
            Detail       = $samplePath
        })
    }
}

if ($S1CpuAvg -ge 8.0 -or $S1CpuPeak -ge 25.0) {
    $s1Sev = if ($S1CpuAvg -ge 12.0) { "HIGH" } else { "MEDIUM" }
    $Findings.Add([pscustomobject]@{
        Severity = $s1Sev
        Category = "SentinelAgentCpu"
        Headline = "SentinelAgent.exe 60s CPU avg is ${S1CpuAvg}% (peak ${S1CpuPeak}%)"
        Detail   = "Pass -AnalyzerReportPath to correlate per-process event processing share"
    })
}

## ============================================================================
# 10. OVERALL RISK RATING & ARTIFACT GENERATION (LOCAL + REMOTEOPS)
# ============================================================================
$OverallRisk = "LOW"
if (@($Findings | Where-Object { $_.Severity -eq "HIGH" }).Count -gt 0) {
    $OverallRisk = "HIGH"
} elseif (@($Findings | Where-Object { $_.Severity -eq "MEDIUM" }).Count -gt 0) {
    $OverallRisk = "MEDIUM"
}

$TotalRuntimeSec = [math]::Round($TotalSw.Elapsed.TotalSeconds, 1)
$SortedImpactApps = @($AppImpactList | Sort-Object ImpactScore -Descending)

# Populate Top 10 3rd-party apps into $DatasetRows so RemoteOps / SDL always receives app inventory even when findings=0
foreach ($topApp in ($SortedImpactApps | Select-Object -First 10)) {
    $DatasetRows.Add([pscustomobject]@{
        TimestampUtc = (Get-Date).ToUniversalTime().ToString("o")
        Hostname     = $Hostname
        RecordType   = "ThirdPartyAppProfile"
        Severity     = if ($topApp.ImpactScore -ge 50) { "MEDIUM" } else { "INFO" }
        Subject      = "$($topApp.BrandPublisher) | $($topApp.ProcessName)"
        MetricValue  = $topApp.ImpactScore
        MetricUnit   = "impact_score"
        Detail       = "cpu=$($topApp.CpuPct)%; mem=$($topApp.WorkingSetMB)MB; writeOps=$($topApp.WriteOpsPerSec)/s; spawns=$($topApp.ChildSpawnsPerMin)/m; hooked=$($topApp.S1DllInjected); folder=$($topApp.SuggestedExclusionFolder)"
    })
}

$DatasetRows.Insert(0, [pscustomobject]@{
    TimestampUtc = (Get-Date).ToUniversalTime().ToString("o")
    Hostname     = $Hostname
    RecordType   = "HostPreFlightSummary"
    Severity     = $OverallRisk
    Subject      = "SentinelAgent_$S1Version"
    MetricValue  = $S1CpuAvg
    MetricUnit   = "s1_cpu_avg_pct"
    Detail       = "findings=$($Findings.Count); s1PeakPct=$S1CpuPeak; sysCpuAvg=$SysCpuAvg; wmiMemMB=$WmiMemTotalMB; thirdPartyApps=$($SortedImpactApps.Count)"
})

$FullReport = [ordered]@{
    SchemaVersion     = "2.8"
    TimestampUtc      = (Get-Date).ToUniversalTime().ToString("o")
    HostSummary       = [ordered]@{
        Hostname          = $Hostname
        LogicalCores      = $LogicalCores
        TotalRamMB        = $TotalRamMB
        FreeRamPct        = $FreeRamPct
        S1AgentVersion    = $S1Version
        OverallRisk       = $OverallRisk
        FindingCount      = $Findings.Count
        RuntimeSec        = $TotalRuntimeSec
        ProcessLogSource  = "$ProcessLogSource ($([math]::Round($EffectiveSpanMins,1))m)"
    }
    QuietWindowMetrics = [ordered]@{
        ObservationWindowSec = [math]::Round($ElapsedCpuSec, 1)
        S1CpuAvgPct          = $S1CpuAvg
        S1CpuPeakPct         = $S1CpuPeak
        S1MemPeakMB          = $S1MemPeakMB
        SystemCpuAvgPct      = $SysCpuAvg
        SystemCpuPeakPct     = $SysCpuPeak
    }
    Findings          = @($Findings)
    ProcessSpawnerLoops = @($SpawnerLoops)
    WmiHealth         = [ordered]@{
        WinmgmtMemMB            = $WmiWinmgmtMemMB
        WmiPrvSETotalMemMB      = $WmiMemTotalMB
        Error0x80041032Count15m = $WmiCancelledCount
        Win32NTLogEventCount15m = $WmiNtLogEventCount
        TopCaller5858           = $TopWmiCaller
    }
    InteropAndDrivers = [ordered]@{
        SvchostInspected       = $SvchostInspected
        SvchostDenied          = $SvchostAccessDenied
        CoLoadedThirdPartyDlls = @($CoLoadedSummaryList)
        ThirdPartyMinifilters  = @($ThirdPartyFilters)
    }
    TopAppsByImpact          = @($SortedImpactApps | Select-Object -First 25)
    TargetedWorkloadDeepDive = @($TargetedDeepDive)
}

if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -Path $OutputDir -ItemType Directory -Force | Out-Null
}

# Visual UI JSON for S1_PreFlight_Viewer.html (Both Hostname-stamped and Static name for RSO Custom Path)
$LocalDashboardJsonPath = Join-Path $OutputDir "S1_PreFlight_Dashboard_${Hostname}.json"
$StaticLocalJsonPath    = Join-Path $OutputDir "S1_PreFlight_Dashboard.json"

$ReportJsonStr  = $FullReport | ConvertTo-Json -Depth 7
$DatasetJsonStr = ConvertTo-Json -InputObject @($DatasetRows) -Depth 4

Write-Utf8NoBom -FilePath $LocalDashboardJsonPath -Content $ReportJsonStr
Write-Utf8NoBom -FilePath $StaticLocalJsonPath    -Content $ReportJsonStr

# RemoteOps / Singularity Data Lake Automatic Output Directory Mirroring
$TargetRsoDirs = New-Object System.Collections.Generic.List[string]
foreach ($candidateDir in @($Env:S1_OUTPUT_DIR_PATH, $PWD.Path)) {
    if (-not [string]::IsNullOrWhiteSpace($candidateDir)) {
        try {
            if (-not (Test-Path -LiteralPath $candidateDir)) {
                New-Item -Path $candidateDir -ItemType Directory -Force | Out-Null
            }
            $resolvedDir = (Resolve-Path -LiteralPath $candidateDir -ErrorAction Stop).Path.TrimEnd('\')
            $resolvedOut = (Resolve-Path -LiteralPath $OutputDir -ErrorAction Stop).Path.TrimEnd('\')
            if ($resolvedDir -ne $resolvedOut -and -not $TargetRsoDirs.Contains($resolvedDir)) {
                $TargetRsoDirs.Add($resolvedDir)
            }
        } catch {}
    }
}

if (-not [string]::IsNullOrWhiteSpace($Env:S1_XDR_OUTPUT_FILE_PATH)) {
    # Singularity Data Lake (XDR) Mode: ONLY write flat dataset.json so nested UI JSON does not fail XDR upload
    try {
        $xdrParent = Split-Path -Path $Env:S1_XDR_OUTPUT_FILE_PATH -Parent
        if (-not [string]::IsNullOrWhiteSpace($xdrParent) -and -not (Test-Path -LiteralPath $xdrParent)) {
            New-Item -Path $xdrParent -ItemType Directory -Force | Out-Null
        }
        Write-Utf8NoBom -FilePath $Env:S1_XDR_OUTPUT_FILE_PATH -Content $DatasetJsonStr
    } catch {}
} else {
    # Singularity Operation Center (Console Zip) Mode: Write full Dashboard JSON + dataset.json into RSO output dir
    foreach ($rDir in $TargetRsoDirs) {
        try {
            Write-Utf8NoBom -FilePath (Join-Path $rDir "S1_PreFlight_Dashboard_${Hostname}.json") -Content $ReportJsonStr
            Write-Utf8NoBom -FilePath (Join-Path $rDir "dataset.json")                            -Content $DatasetJsonStr
        } catch {}
    }
}

# ============================================================================
# 11. STREAMLINED CONSOLE SUMMARY (CAPPED ~25 LINES, <= 98 CHARS PER LINE)
# ============================================================================
$CovStatus = if ($CoverageNotes.Count -eq 0) { "coverage OK" } else { "WARN: " + ($CoverageNotes -join ", ") }
$SpanPrint = [math]::Round($EffectiveSpanMins, 1)

Write-Output (ConvertTo-TruncatedLine "S1 PRE-FLIGHT v2.8  $Hostname | $LogicalCores vCPU | $S1Version")
Write-Output (ConvertTo-TruncatedLine "RESULT $OverallRisk ($($Findings.Count) findings) | spawners: $ProcessLogSource (${SpanPrint}m) | runtime ${TotalRuntimeSec}s | $CovStatus")
Write-Output (ConvertTo-TruncatedLine ("AGENT cpu {0}% avg / {1}% peak | mem {2}MB | SYS cpu {3}% / {4}% | free RAM {5}%" -f $S1CpuAvg, $S1CpuPeak, $S1MemPeakMB, $SysCpuAvg, $SysCpuPeak, $FreeRamPct))

Write-Output "FINDINGS"
if ($Findings.Count -eq 0) {
    Write-Output " None - workload meets pre-flight thresholds for Audit-to-Protect cutover."
} else {
    $fIdx = 1
    foreach ($f in ($Findings | Select-Object -First 6)) {
        Write-Output (ConvertTo-TruncatedLine (" {0} [{1}] {2}" -f $fIdx, $f.Severity, $f.Headline))
        if (-not [string]::IsNullOrWhiteSpace($f.Detail)) {
            Write-Output (ConvertTo-TruncatedLine ("          {0}" -f $f.Detail))
        }
        $fIdx++
    }
    if ($SpawnerLoops.Count -gt 0) {
        Write-Output " NOTE: Do NOT apply child-process (Extended) exclusions on spawner parents; fix loop/poll rate."
    }
}

$DllPrint = if ($CoLoadedSummaryList.Count -gt 0) { $CoLoadedSummaryList -join ", " } else { "none" }
$FltPrint = if ($ThirdPartyFilters.Count -gt 0) { $ThirdPartyFilters -join ", " } else { "none" }
Write-Output (ConvertTo-TruncatedLine "INTEROP DLLs: $DllPrint | 3p filters: $FltPrint")

$TopAppsPrint = if ($SortedImpactApps.Count -gt 0) {
    ($SortedImpactApps | Select-Object -First 4 | ForEach-Object { "$($_.ProcessName)[$($_.BrandPublisher)] $($_.ImpactScore)" }) -join " | "
} else { "none" }
Write-Output (ConvertTo-TruncatedLine "TOP APPS BY IMPACT $TopAppsPrint")
Write-Output (ConvertTo-TruncatedLine "UI JSON (HTML Viewer): $LocalDashboardJsonPath")
if ($TargetRsoDirs.Count -gt 0) {
    Write-Output (ConvertTo-TruncatedLine "RSO OUTPUT DIR:        $($TargetRsoDirs[0])")
}