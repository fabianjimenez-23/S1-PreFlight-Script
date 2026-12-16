$readmeContent = @'
# 🛡️ SentinelOne Pre-Flight Check (`v2.8`)

![Version](https://img.shields.io/badge/Version-2.8-6b21a8?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20PowerShell%205.1%2B-0078D6?style=flat-square)
![RemoteOps](https://img.shields.io/badge/SentinelOne-RemoteOps%20%26%20Data%20Lake%20Ready-10b981?style=flat-square)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20%28Offline%20HTML%20Viewer%29-f59e0b?style=flat-square)

A lightweight, **zero-dependency Windows pre-deployment and performance readiness diagnostic tool** for **SentinelOne**.

**Repository:** `https://github.com/fabianjimenez-23/S1-PreFlight-Script`

Built for Technical Account Managers (TAMs), Sales Engineers, and Endpoint Administrators to baseline host resource utilization, detect competing kernel minifilter drivers or injected security modules, measure process creation velocity, and identify high-churn third-party applications that require **Path / Signer / Performance Exclusions** before moving policies from *Detect* to *Protect* (or during legacy AV/EDR migrations).

---

## 📦 Repository Contents

| File | Description |
|---|---|
| **`Invoke-S1PreFlightCheck.ps1`** | Primary PowerShell diagnostic collector (`v2.8`). Automatically detects Local CLI vs. SentinelOne RemoteOps (`RSO`) execution. |
| **`Invoke-S1PreFlightCheck.txt`** | Plain-text copy of the PowerShell script for sharing across strict email gateways that block `.ps1` attachments. |
| **`S1_PreFlight_Viewer.html`** | Offline, zero-dependency interactive HTML/JS dashboard. Drag-and-drop the generated JSON report to view visual risk scores, filter drivers, and ranked exclusion candidates (no data ever leaves your browser). |
| **`README.md` / `Readme.txt`** | Full documentation for Local PowerShell execution, RemoteOps **Singularity Operation Center**, and **Singularity Data Lake (Event Search)**. |

---

## ✨ Key Capabilities & What's New in `v2.8`

1. **Zero-Overhead Performance Baseline:**
   * Samples CPU load (`%`), available RAM (`MB`), and disk queue length using native Windows WMI/CIM counters (avoiding the ~6% CPU overhead of heavy WPR/ETL traces).
2. **Smart RemoteOps (`RSO`) Auto-Detection (`20s` vs. `60s` Window):**
   * Automatically detects when launched by the SentinelOne Agent via RemoteOps (`$Env:S1_OUTPUT_DIR_PATH`, `$Env:S1_XDR_OUTPUT_FILE_PATH`, or `SentinelRSO` working path) and dynamically reduces the default observation window from **60 seconds to 20 seconds** (`~48.5s` total runtime) so tasks never hit default 60-second console timeouts.
3. **Dual RemoteOps Output Routing:**
   * **Singularity Operation Center Mode (`SentinelCloud`):** Outputs the full nested `S1_PreFlight_Dashboard_<Hostname>.json` and `dataset.json` into `$Env:S1_OUTPUT_DIR_PATH`, enabling the purple **`Download file`** button in **Agent Tasks** for instant offline review in `S1_PreFlight_Viewer.html`.
   * **Singularity Data Lake Mode (`SingularityXDR` / `Event Search`):** Automatically detects `$Env:S1_XDR_OUTPUT_FILE_PATH` and outputs **only** the flat JSON array (`dataset.json`) to the XDR upload path so nested UI JSON objects never trigger `Cannot upload files to destination`.
4. **Deep Exclusion & Compatibility Auditing:**
   * **Kernel Minifilter Drivers (`fltmc`):** Enumerates active filter drivers and altitudes to spot competing AV/EDR/DLP drivers (`320000–389999` & `260000–269999`).
   * **Process Creation Velocity:** Audits Security Event ID `4688`, Sysmon Event ID `1`, and WMI process creation rates to flag high-velocity build/script spawners (`>300 procs/min`).
   * **Ranked Third-Party Software Inventory:** Scores non-Microsoft processes by open handles, I/O throughput, thread count, and CPU time to surface exact Path/Signer exclusion candidates.
   * **In-Process DLL Hook Inspection:** Checks critical system processes (`lsass`, `svchost`, `explorer`, `w3wp`, `sqlservr`) for injected third-party security/monitoring `.dll` modules.

---

## 🚀 Execution Method 1: SentinelOne RemoteOps (`Singularity Operation Center`)
*Recommended for single-host or small-group deep-dive troubleshooting using the offline HTML Dashboard Viewer.*

### Step 1: Upload the Script to the RemoteOps Library
1. In the SentinelOne Management Console, navigate to **RemoteOps > Library**.
2. Click **Create New > Script** *(or edit your existing script)*.
3. Configure the script details:
   * **Script Name:** `s1-preflight-check`
   * **Script Type:** `Data Collection`
   * **OS:** `Windows`
4. Upload **`Invoke-S1PreFlightCheck.ps1`**, set the default **Script Execution Timeout** to **`180` seconds**, and click **Submit**.

### Step 2: Run the Script & Download the JSON Report
1. In **RemoteOps > Library**, click the **Play (`▷`)** icon next to `s1-preflight-check`.
2. On the **Input/Output** screen:
   * **Output destination:** Select **`Singularity Operation Center`** *(Download the output data from the console)*.
   * **Customized full path for script results:** Leave **completely blank** *(the agent automatically collects the output from `$Env:S1_OUTPUT_DIR_PATH`)*.
   * Click **Next**.
3. On the **Task Configuration** screen:
   * **Script Execution Timeout:** Set to **`180` seconds** *(gives busy production servers plenty of buffer beyond the ~48.5s runtime)*.
   * Select your target Windows endpoint(s) and click **Submit**.
4. Wait ~50 seconds, then navigate to **Agent management > Agent Tasks**:
   * Click on the **Completed** task row.
   * In the right-hand **Script Execution Details** drawer, click the purple **`Download file`** button.
   * Extract **`S1_PreFlight_Dashboard_<Hostname>.json`** from the downloaded `.zip` and drag-and-drop it into **`S1_PreFlight_Viewer.html`**.

---

## 📊 Execution Method 2: SentinelOne RemoteOps (`Singularity Data Lake / Event Search`)
*Recommended for fleet-wide assessments across multiple endpoints where you want to query and sort results centrally in Event Search.*

### Step 1: Prerequisite — Data Export Profile
Ensure you have a valid **Data Export Profile** configured under **Policies and settings > RemoteOps settings > Data Export** using:
* **API Key:** A **Singularity Data Lake Log Write Access Key** *(created from the Singularity Data Lake user menu > **API Keys > Log Access Keys > Add Write Key**; note that Console User REST API tokens and Site Installation tokens are not Data Lake Write Keys)*.
* **Output URL:** Your regional Singularity Data Lake ingest URL (e.g., `https://xdr.us1.sentinelone.net`).

### Step 2: Run the Script Toward Singularity Data Lake
1. In **RemoteOps > Library**, click the **Play (`▷`)** icon next to `s1-preflight-check`.
2. On the **Input/Output** screen:
   * **Output destination:** Select **`Singularity Data Lake`** *(Query the output data from Event Search)*.
   * **Select data export profile:** Choose your Data Export Profile.
   * **Keyword (optional):** Enter an alphanumeric tag (letters and numbers only, no spaces or symbols), such as **`preflight28`**.
   * **Customized full path for script results:** Leave **completely blank**.
3. Click **Next**, set **Script Execution Timeout** to **`180` seconds**, select your target endpoints, and click **Submit**.

### Step 3: Query Results in `Event Search`
Once the task shows **Completed** in **Agent Tasks**, click **`Event Search v`** in the task details panel *(or open **Event Search** from the left sidebar)* and run any of the following queries:

#### 1. Clean Table of All Pre-Flight Records (Filters Out Raw `stdout` Lines)
```text
rsoKeyword contains "preflight" AND RecordType = *
| columns Hostname, RecordType, Severity, Subject, MetricValue, MetricUnit, Detail
