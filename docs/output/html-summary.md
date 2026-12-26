# HTML summary

Add `-H` or `--html-summary` to [collect](../commands/collect.md) to review a collection in one HTML file. Open it in a current version of Edge, Chrome, Firefox or Safari with JavaScript enabled. All data, graphics and controls are embedded. No server or internet connection is required.

[Open the sample report](sample-report.html){ .md-button .md-button--primary target="_blank" rel="noopener" }
[Download HTML](sample-report.html){ .md-button download="Kumade-Sample.html" }

The sample uses fictional data. In **Alerts**, select `DemoSync.exe` under **Paths to review** to see the file, process and startup alerts together. In **Live info**, open `DemoSync.exe` and select **TCP Connections · PID 4716** to find its remote address. [Watch the walkthrough (GIF)](html-summary.gif).

**Upgrading from v1.2.0?** In that release, `-H` selected historical VSS snapshots. In v1.3.0, `-H` writes the HTML report and `-s` selects snapshots. Use `--vss-snapshots` in existing scripts. Check `kumade collect --help` for `--html-summary` before using it.

![Example collection on a fictional Windows computer, with sizes, counts and settings](html-summary.png)

## Save a report

Run this command in an elevated PowerShell on the Windows computer. In this example, `E:` is a separate evidence drive.

```powershell
.\kumade.exe collect -w -o E:\Evidence -H E:\Reports\HOST01.html
```

Omit `-w` to use the wizard. Choose a new `.html` or `.htm` filename for each run. Relative names start in the working directory. Kumade creates missing parent directories and refuses to overwrite an existing file. The same source-volume protections apply to the report and the evidence.

To review an offline image and save the collected files in a ZIP, run this command.

```powershell
.\kumade.exe collect -w --image E:\Images\HOST02.E01 --zip F:\Evidence --html-summary F:\Reports\HOST02.html
```

The report works with directory, ZIP, VHDX, E01, SFTP and S3 output. It is optional and written **on the collector** after the evidence is saved or delivered, including for partial collections. It does not go inside the archive or to the remote receiver. A report write failure leaves the saved evidence in place.

!!! warning "Protect the report like the evidence"
    The report is **unencrypted**, even if the ZIP is encrypted. Paths, usernames, process command lines, network addresses and other live data can contain sensitive information. Store it on protected media. It is outside the evidence seal. Retain the original [manifests and verification records](verification.md) and any delivery receipt.

    On Windows volumes that support access controls, Kumade grants the account running the collection read access to the report. You can open it in a normal browser after running Kumade as administrator. If you used a different administrator account, grant your analyst account read access to the HTML file only.

## Report failures and exit codes

Kumade checks the report path before collection. An invalid filename or an existing file stops the command with exit code `2`. After Kumade saves or delivers the evidence, it handles reporting problems separately.

| What happened | What to expect |
|---|---|
| The HTML file could not be written | Kumade warns on stderr, including with `--background`. The collection keeps its exit code of `0` for complete or `3` for partial. Scripts that need the report should also check that the requested file exists. |
| A live dataset, scan summary or alert table could not be verified | Kumade omits its contents, names the affected file in a red integrity warning and returns `2`. Other verified tables remain available if the report can be saved. [Verify the collection](verification.md) before relying on it. |
| A verified table could not be displayed | Kumade warns on stderr and marks the table **Unavailable**. Check the original file. The acquisition exit code stays the same. |

An unavailable table is different from an empty one. Only the latter confirms that the provider returned no rows.

## Review the collection

Open **Collection settings** to check the [collection policy](../collection/policy.md), OS detection, size limits and omissions. Search the artifact table for a selector such as `ServerRoles.IIS` and open a definition to see its priority and source OS requirements.

When several definitions match the same file, the chart counts it once. Kumade prefers a default definition, then an optional one, then a scan. The first artifact ID in alphabetical order breaks ties. Turn on **Include shared files in every matching category** to see all matching topics. When you select several bars, the combined selection still counts each record once.

1. Check the host, collection start in UTC, elapsed time and completeness. Select **Partial**, **Failed** or **Discovery errors** for the affected records. **Run details** includes exact times, retries, error groups, results of enabled scans, output size and coverage by source.
2. Under **Evidence by category**, switch between **Size** and **Files**. Select one or more bars, then **View selection**. Select a bar again or remove its chip to clear that filter. Sizes are bytes read, including partial reads. File counts are successful files and streams. The packaged size also depends on compression and metadata.
3. In **Artifact explorer**, search for a path, artifact, collection switch, handling caution or SHA-256. Select a family to read its purpose, locations, matching patterns and coverage. A file can match several families, so family totals can overlap. Open **Files & streams** for exact paths, timestamps, byte counts, hashes and acquisition errors. Sort by a column heading. To find files counted in another bar, select the group in **Collection settings**.
4. In **Collection settings**, open **View all**. Enabled options appear in green, disabled options in red and skipped entries in amber. A skipped category can mean that no matching files were found. Check coverage before concluding that an artifact was absent.
5. Choose **Print summary** to print the overview, unfiltered alert counts and run details or save them as a PDF. Use the original HTML to browse the complete tables.

## Investigate alerts

To include both YARA scans, run the following on a live Windows host. Persistence Hunter runs by default. The two YARA scans are optional. Adding `-H` alone does not turn them on.

```powershell
.\kumade.exe collect -w --scan-processes --scan-files --yara-ruleset core -o E:\Evidence -H E:\Reports\HOST01.html
```

![Illustrative alerts with severity, top rules and paths shared by scans](html-alerts.png)

1. Open **Alerts** and check the status of each scan. Select **File YARA**, **Process YARA**, **Suspicious persistence** or **Sigma · IIS** to focus on one source. A partial scan may have missed evidence.
2. Select a severity, rule, check or path to narrow the results. Select it again to undo that filter. Search for a PID, path, hash, technique or rule metadata. **Reset filters** restores the full list.
3. Open a row. YARA details include the rule metadata and sample locations. Use **View file in manifest** when available to compare the scanned and collected file hashes. For a process, check its PID and creation time against **Live info**. Antivirus processes can contain signatures or copies of suspicious content.
4. **Paths to review** ranks targets seen by multiple scans first. A disk match, a process match and a startup entry at the same path deserve a closer look. Check times and hashes because the file at a path can change. Paths can link across scans on the same live computer or within a single offline source.

Each YARA rule match on a file or process counts once, regardless of how many strings matched. Only [Persistence Hunter](../commands/hunt-persistence.md#how-entries-are-rated) rows with `Disposition` set to `Alert` add to the alert count. For example, an unfamiliar program can have Medium severity and still belong in **Needs review**.

Select **Suspicious**, **Needs review**, **Inventory** or **All entries** under Persistence Hunter. **Group by target** combines registrations with the same computer, source, resolved path, SHA-256 and disposition. The group displays the highest severity. Open it to inspect each registration, or uncheck the box to see every row. Charts and counts use the underlying entries. The original `ScanResults/Persistence.csv` keeps them all. A startup entry alone does not prove execution.

### Review Sigma alerts

When `collect -H` acquires IIS W3C or HTTPERR logs under `windows.iis`, Kumade checks the bytes as it copies them. It uses the bundled Sigma rules without reopening the live logs. All logs share up to `--threads` additional workers for rule matching. If Kumade cannot start those workers, the copy workers perform the checks themselves. Large IIS logs can take longer to copy with `-H`. Only completed logs with a matching manifest SHA-256 contribute to the results. **Not run** means no logs were analyzed.

1. In **Alerts**, select **Sigma · IIS**. **Sigma summary** shows logs scanned, IIS requests, HTTPERR records, rules loaded and matches.
2. Choose **All levels** or click a severity in the chart. Narrow the results by log type, rule, IP address, URI or log file. **Reset filters** restores the full view.
3. Open a row to review the log line, request and response. **View log in manifest** opens the collected file’s details. HTTPERR may show requests that HTTP.sys rejected before they reached IIS.
4. Use **Open rule** for the exact bundled YAML and **Upstream** for the detection it was based on. YARA sources, Persistence Hunter check definitions and MITRE ATT&CK references also open in a separate tab when available. The report contacts no external sites until you follow a link. Treat URLs in evidence as untrusted.

**Partial** means coverage is incomplete. Check the warning for unreadable IIS folders, missing logs or malformed rows. A discovery failure outside the IIS locations does not affect the Sigma status. HTTPERR records are excluded from IIS correlations. The standalone report warns when that exclusion affects a custom rule.

Sigma levels come from the rules. One request can match several rules. A correlation lists each participating request. Check other evidence before concluding that an attack succeeded.

The HTML table is limited to 100,000 matches or 64 MiB of uncompressed JSON. During collection, Kumade also limits candidate requests to 100,000 or 64 MiB and correlation rows to 64 MiB. If a limit is exceeded, the report marks the table **Unavailable**. To see all rows or add local rules, run [`sigma-scan`](../commands/sigma-scan.md) on the saved logs and use its CSV or JSONL tables.

### Filter by YARA Forge tier

After a Full scan, choose **Core only** in **Alerts** to start with the rules [YARA Forge](https://yarahq.github.io/) selects for fewer false positives. To include more hunting rules, check **Extended** too. Choose **All tiers** to restore the wider view. Every tier is visible when the report opens.

| Forge tier | Which matches it shows |
|---|---|
| **Core** | Rules in Core, including when the scan used Extended or Full |
| **Extended** | Additional rules in Extended that Core omits |
| **Full** | Additional rules found only in Full |
| **Custom** | Local rules outside a recognized Forge package |
| **Unknown** | Matches with insufficient information to determine the tier |

The packages overlap, so each rule gets one tag for the smallest package expected to contain it. Open a match to see **Scanned package**, which can differ between file and process scans. Kumade infers membership offline from the package header, creation date and rule metadata using [Forge’s selection criteria](https://github.com/YARAHQ/yara-forge/blob/master/main/rule_output.py). If the package policy is unfamiliar, Kumade leaves uncertain tiers as **Unknown**.

Tier filters work together with the signature filters, search and charts. They change the YARA rows and charts while preserving Persistence Hunter results, scan totals and the original evidence. A rule in any tier can detect a real threat. Review hidden matches before closing the investigation.

### YARA levels

Both standalone and integrated YARA scans add `Level`, `Score` and `Quality` to detection rows. Kumade prefers a recognized `severity`, then `level` in the rule metadata. Names and values are case-insensitive. `info` also means Informational. Without a recognized label Kumade uses these score ranges.

| Score | Level |
|---|---|
| 90–100 | Critical |
| 80–89 | High |
| 60–79 | Medium |
| 40–59 | Low |
| 0–39 | Informational |
| Missing or invalid | Unrated |

These bands are Kumade's triage convention. A rule marked Critical stays Critical even when it scores 75. The score must be an integer between 0 and 100. Quality can be negative and never changes the level. Missing or invalid numbers are blank in CSV and `null` in JSONL. The original `Metadata` stays available.

The report checks scan tables against the collection seal. A verified scan CSV over 64 MiB stays in the evidence and is marked **Unavailable** in the browser. Check **Run details** and the original CSV for that scan.

### Inspect a matched image

Use **Columns** or scroll sideways in the results table. On wider screens the target stays visible beside the hashes. Open a result to see its evidence and clickable HTTP or HTTPS references. The report opens offline. Following an external link contacts that site.

| Column | What to check |
|---|---|
| `Signed` | **Yes** means the PE matched an intact embedded signature or an authenticated local Windows catalog entry. **No** means neither matched after Kumade checked the available catalogs. **Unknown** covers incomplete evidence and signatures that could not be verified. **N/A** means no PE image was recognized. |
| `OriginalFileName` | Compare this PE version field with the observed filename to spot a possible rename. The author controls the value. |
| `Publisher` | The organization or name on the signing certificate. This can be blank even when a signature is present. |
| `SHA256` | Identifies the complete file read from disk. Compare with the acquired file's hash when available. |
| `ImpHash` | Groups PE files by their ordered imports using the YARA `pe.imphash()` convention. A shared value can suggest related builds. Unrelated files can share it too. Empty or unreadable imports leave the field blank. |

For process matches the fields describe the image on disk at inspection time. Kumade skips inaccessible, remote, reparse-point and oversized process images (over 256 MiB). A signed program can have malicious code in memory. A valid signature alone does not establish trust. Kumade does not perform a full certificate-chain, time or revocation check.

**Hide Microsoft-signed** requires the Microsoft organization and a verified issuing key from the built-in Microsoft list. **Hide other signed** requires a different identified publisher and a matching issuer. Unresolved and self-signed publishers stay visible. Both filters start off. They change the visible YARA rows and charts without removing evidence or hiding Persistence Hunter findings. **Reset filters** restores the full view. CSV and JSONL also record `SignerGroup` and `SignatureEvidence`.

## Investigate the host

Open **System overview** for the recorded Windows installation date, OS build, disks, profiles and accounts, when available. An OS upgrade can change the installation date. It does not establish the computer's first use.

**Live info** shows the [datasets](../live-info.md) returned by that collection. Search by dataset name, filter all fields or one column, and select a row for its full values. For example, open a process and follow its PID to TCP connections or UDP endpoints. You can also start from a connection and inspect the owning process. Check capture and process creation times because Windows can reuse PIDs.

Offline collections cannot show a past list of running processes or open sockets. When acquired, unchanged `SYSTEM` and `SOFTWARE` hives can supply host information. Kumade checks their hashes and uses matching transaction logs when available. Missing or unreadable information stays unknown. See the individual sources for registry recovery warnings.

Artifact notes adapt the [Windows reference at artefacts.sh](https://artefacts.sh/#windows) by Michael Abbassat, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). File selectors come from the catalog used for the run.
