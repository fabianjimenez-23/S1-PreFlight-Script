===============================================================================
SENTINELONE PRE-FLIGHT WORKLOAD & INTEROP ASSESSMENT (v2.8 - RemoteOps Edition)
===============================================================================

1. OVERVIEW
-----------
Invoke-S1PreFlightCheck.ps1 is a read-only diagnostic script for Windows
endpoints and servers prior to transitioning SentinelOne Agent from Audit
(Detect) to Protect mode, or before placing newly built servers into rotation.

What It Checks:
  * Quiet Observation Window FIRST: Samples SentinelOne Agent and System CPU/RAM
    before running log/module queries to prevent observer-effect CPU spikes.
    - Local Execution Default:      60 seconds
    - Remote Ops Auto-Detected:     20 seconds (completes in ~45s to stay safely
                                    below the 60s default Remote Ops timeout)
  * High-Frequency Process Spawner Loops: Detects parent->child CLI loops via
    Sysmon Event ID 1, Security Event ID 4688, or a WMI ProcessStartTrace fallback.
  * WMI Health & Event ID 5858 Attribution: Checks Winmgmt / WmiPrvSE memory
    pressure, 0x80041032 (WBEM_E_CALL_CANCELLED) churn, and top callers.
  * Co-Loaded 3rd-Party DLLs & Minifilters: Inspects svchost.exe / WmiPrvSE.exe
    for 3rd-party DLLs co-loaded alongside S1 InProcessClient64.dll and lists
    active non-Microsoft minifilter drivers and altitudes.
  * Non-OS Application Write Churn & Exclusion Guidance: Ranks 3rd-party
    processes by Composite Impact Score (spawns/min, write ops/sec, write MB/sec,
    CPU %, and S1 hook state) and recommends safe exclusion modes.
  * Automatic CLI Secret Redaction: Redacts passwords, bearer tokens, API keys,
    URI credentials, and -EncodedCommand blobs before writing output.

-------------------------------------------------------------------------------
2. PACKAGE CONTENTS
-------------------------------------------------------------------------------
  * Invoke-S1PreFlightCheck.ps1  - Main PowerShell script (v2.8)
  * Invoke-S1PreFlightCheck.txt  - Plain-text copy of the script for email/review
  * S1_PreFlight_Viewer.html     - Offline visual dashboard viewer (drag & drop
                                   S1_PreFlight_Dashboard_<Hostname>.json)
  * Readme.txt                   - This guide

-------------------------------------------------------------------------------
3. OPTION A: RUNNING FROM THE SENTINELONE CONSOLE (REMOTE OPS)
-------------------------------------------------------------------------------
Step 1 - Upload the Script:
  1. In the SentinelOne Console, go to Automation > Remote Ops > Library.
  2. Click "Upload New Script".
  3. Set Script Type = "Data Collection", OS = "Windows", and upload
     Invoke-S1PreFlightCheck.ps1.

Step 2 - Run the Script on Target Endpoints:
  1. Select your target Windows endpoint(s) and click Actions > Remote Ops >
     Run Script (or click the Play icon next to the script in the Library).
  2. Input Parameters: Leave blank (v2.8 auto-detects Remote Ops and runs a
     20-second quiet window so the task finishes in ~45 seconds).
  3. Output Destination:
     * Recommended (For HTML Viewer): Select "Singularity Operation Center"
       (or "SentinelOne Cloud - Download output from the Console").
       - No Data Export Profile is required.
       - Leave Output Files Path on default (S1_OUTPUT_DIR_PATH). If prompted
         to specify a file path, enter: C:\Temp\S1_PreFlight_Dashboard.json
     * Optional (For Event Search / Fleet Queries): Select "Singularity Data Lake"
       and choose your Data Export Profile.
  4. Script Execution Timeout: Set to 180 seconds (recommended best practice,
     though v2.8 is engineered to complete under the 60s default timeout).
  5. Click Submit / Run.

Step 3 - View & Download Results (~45-60 Seconds):
  1. Navigate to Agent Management > Agent Tasks (or Automation > Tasks).
  2. Click "View Output" on the completed task to read the 25-line console summary.
  3. Click "Download" to download the results .zip archive.
  4. Extract S1_PreFlight_Dashboard_<Hostname>.json and drag-and-drop it into
     S1_PreFlight_Viewer.html in any modern browser.

-------------------------------------------------------------------------------
4. OPTION B: RUNNING LOCALLY IN POWERSHELL (AS ADMINISTRATOR)
-------------------------------------------------------------------------------
Open an elevated 64-bit PowerShell prompt and run:

  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
  .\Invoke-S1PreFlightCheck.ps1

Optional Parameters:
  -ObservationWindowSec <int>     Quiet sampling window in seconds (default: 60 local / 20 RSO)
  -EventLookbackMins <int>        Sysmon 1 / Security 4688 lookback window (default: 30)
  -OutputDir <string>             Local output folder (default: "C:\Temp")
  -TargetHighlightPattern <regex> Regex of workload names to highlight in Deep Dive
  -SelfTest                       Runs built-in redaction & helper self-tests

Local Output Files (Written in UTF-8 without BOM):
  * C:\Temp\S1_PreFlight_Dashboard_<Hostname>.json  (Load into S1_PreFlight_Viewer.html)
  * C:\Temp\S1_PreFlight_Dashboard.json             (Static filename copy)
===============================================================================