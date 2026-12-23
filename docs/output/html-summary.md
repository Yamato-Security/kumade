# HTML summary

Add `-H` or `--html-summary` to [collect](../commands/collect.md) to review a collection in one HTML file. Open it in a current version of Edge, Chrome, Firefox or Safari with JavaScript enabled. All data, graphics and controls are embedded. No server or internet connection is required.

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
| A live dataset or process scan summary could not be verified | Kumade omits its contents, names the affected file in a red integrity warning and returns `2`. Other verified tables remain available if the report can be saved. [Verify the collection](verification.md) before relying on it. |
| A verified table could not be displayed | Kumade warns on stderr and marks the table **Unavailable**. Check the original file. The acquisition exit code stays the same. |

An unavailable table is different from an empty one. Only the latter confirms that the provider returned no rows.

## Review the collection

When several definitions match the same file, the chart counts it once. Kumade prefers a default definition, then an optional one, then a scan. The first artifact ID in alphabetical order breaks ties. Turn on **Include shared files in every matching category** to see all matching topics. When you select several bars, the combined selection still counts each record once.

1. Check the host, collection start in UTC, elapsed time and completeness. Select **Partial**, **Failed** or **Discovery errors** for the affected records. **Run details** includes exact times, retries, error groups, results of enabled scans, output size and coverage by source.
2. Under **Evidence by category**, switch between **Size** and **Files**. Select one or more bars, then **View selection**. Select a bar again or remove its chip to clear that filter. Sizes are bytes read, including partial reads. File counts are successful files and streams. The packaged size also depends on compression and metadata.
3. In **Artifact explorer**, search for a path, artifact, collection switch, handling caution or SHA-256. Select a family to read its purpose, locations, matching patterns and coverage. A file can match several families, so family totals can overlap. Open **Files & streams** for exact paths, timestamps, byte counts, hashes and acquisition errors. Sort by a column heading. To find files counted in another bar, select the group in **Collection settings**.
4. In **Collection settings**, open **View all**. Enabled options appear in green, disabled options in red and skipped entries in amber. A skipped category can mean that no matching files were found. Check coverage before concluding that an artifact was absent.
5. Choose **Print summary** to print the overview and run details or save them as a PDF. Use the original HTML to browse the complete tables.

## Investigate the host

Open **System overview** for the recorded Windows installation date, OS build, disks, profiles and accounts, when available. An OS upgrade can change the installation date. It does not establish the computer's first use.

**Live info** shows the [datasets](../live-info.md) returned by that collection. Search by dataset name, filter all fields or one column, and select a row for its full values. For example, open a process and follow its PID to TCP connections or UDP endpoints. You can also start from a connection and inspect the owning process. Check capture and process creation times because Windows can reuse PIDs.

Offline collections cannot show a past list of running processes or open sockets. When acquired, unchanged `SYSTEM` and `SOFTWARE` hives can supply host information. Kumade checks their hashes and uses matching transaction logs when available. Missing or unreadable information stays unknown. See the individual sources for registry recovery warnings.

Artifact notes adapt the [Windows reference at artefacts.sh](https://artefacts.sh/#windows) by Michael Abbassat, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). File selectors come from the catalog used for the run.
