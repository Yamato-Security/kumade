# Windows security

Start with the logs to find out what an endpoint security product detected and when. If you also need the files it isolated, check the scope and size before adding quarantine stores. Treat those files as potentially malicious.

## Choose the scope

| Selection | Default | What it collects |
|---|---|---|
| [Standard collection](index.md) | On | Defender history, **including its quarantine**, selected third-party antivirus logs, Windows event logs and registry hives. |
| [Security logs](catalogue.md#security-logs) · `--security-logs` | Off | 34 definitions for alerts, reports, agent logs, scan databases, selected events and application control policies. |
| [Security content](catalogue.md#security-content) · `--security-content` | Off | 13 definitions for additional quarantine stores, files awaiting analysis, selected settings and specific filenames associated with Careto. |

Both switches add to the current disk selection. Leaving both off preserves the existing `windows.defender` and `windows.antivirus` choices. To collect only the log group from disk, use `-a windows.security-logs`. Use `-a windows.security-content` for the content group. Repeat `-a` to combine specific IDs.

The [wizard](../collection-wizard.md) shows each group’s estimated size and file count. Enter `?` for details. A file can appear under several choices. Kumade counts it once in the total and records every selected ID in `ArtifactIds` in `Manifest.jsonl`. A [custom collector](../commands/custom-collector.md) saves the choices without inspecting the destination computer in advance.

## Examples

On Windows, open an elevated PowerShell window. Preview the defaults plus both optional groups on an external drive. Review `Plan-Files.csv` before collecting.

```powershell
.\kumade.exe collect-test -w --security-logs --security-content --plan-format csv -o E:\Plans\Security
```

Add security logs and policies to a normal collection. This still includes Defender quarantine.

```powershell
.\kumade.exe collect -w --security-logs --zip E:\Evidence\Security.zip
```

Collect only the log group on a live host. `-L` skips live inventory and `-P` skips persistence hunting and the files it finds. This is useful when you want the Defender logs without its quarantine.

```powershell
.\kumade.exe collect -w -L -P -a windows.security-logs --zip E:\Evidence\SecurityLogs.zip
```

From a [DD or E01 image](offline.md#disk-images), collect only Wazuh logs and configuration. Use a protected output location.

```powershell
.\kumade.exe collect -w -P -i D:\Images\Host.E01 -a windows.security-logs.wazuh -a windows.security-content.wazuh -o E:\Evidence\Wazuh
```

## Product selections

Append the suffix to `windows.security-logs.` or `windows.security-content.` where the column lists evidence. For example, `-a windows.security-logs.avast` requests the Avast logs and Chest index. A dash means that group has no dedicated definition for that product. See the [full catalog](catalogue.md) for exact paths.

| Product or indicator | Suffix | Logs | Content |
|---|---|---|---|
| AppLocker / WDAC | `app-control` | AppLocker and Code Integrity events, active policy files | — |
| Avast | `avast` | Antivirus, Icarus and user logs, Chest index | — |
| AVG | `avg` | File reputation database, logs and reports | — |
| Avira | `avira` | Antivirus, Security and VPN logs | — |
| Bitdefender | `bitdefender` | Logs and SQLite databases | — |
| Carbon Black / Bit9 | `carbon-black` | Sensor logs and Parity Agent cache | — |
| Careto | `careto` | — | 53 named file indicators |
| ComboFix | `combofix` | Scan report | — |
| Cortex XDR | `cortex` | Agent and console logs | Files queued for analysis |
| CrowdStrike Falcon | `crowdstrike` | — | Quarantine |
| Cybereason | `cybereason` | Sensor, anti-ransomware and application control logs | — |
| Cylance | `cylance` | OPTICS and PROTECT logs | — |
| Elastic Defend | `elastic` | Endpoint logs | Quarantine files and metadata |
| Emsisoft | `emsisoft` | Scan reports | — |
| ESET | `eset` | Security and management agent logs | User and service profile quarantine |
| F-Secure | `f-secure` | Client logs and scheduled scan reports | — |
| HitmanPro / HitmanPro.Alert | `hitmanpro` | Scan logs and Alert database | HitmanPro quarantine |
| Kaspersky Endpoint Security | `kaspersky` | Reports | Backups of files before disinfection or deletion |
| Malwarebytes | `malwarebytes` | Scan results and service logs | — |
| McAfee / Trellix | `mcafee` | Agent, endpoint, VirusScan, ePO and DLP logs and events | — |
| Microsoft Defender | `defender` | Detection history, diagnostic and event logs | Defender and Microsoft Antimalware quarantine |
| Microsoft Safety Scanner | `safety-scanner` | Scan log | — |
| RogueKiller | `roguekiller` | Scan reports | — |
| SecureAge | `secureage` | Product logs | — |
| SentinelOne | `sentinelone` | Agent logs | — |
| Sophos | `sophos` | Product logs | Anti-Virus quarantine |
| SUPERAntiSpyware | `superantispyware` | User logs | — |
| Symantec Endpoint Protection | `symantec` | Client logs, registration and events | Quarantine, VBN files and ccSubSDK data |
| Sysmon | `sysmon` | Operational event log | — |
| Tanium | `tanium` | Client and install logs | — |
| Tenable Nessus | `nessus` | Scanner and web server logs | Scanner rules |
| TotalAV | `totalav` | Product logs | — |
| Trend Micro | `trend-micro` | Product, connection and report logs | Product quarantine |
| VIPRE | `vipre` | Agent and user logs | — |
| Wazuh | `wazuh` | Agent logs | Local agent configuration |
| Webroot | `webroot` | Product log | — |

## Interpret the evidence

- **Registry.** For the Falcon agent ID, include `windows.registry.system` for the SYSTEM hive. SOFTWARE holds Defender exclusions, Security Center settings and AppLocker policy. Include `windows.registry.profiles` for user settings. The default selection includes both. Check the relevant values in the hives separately.
- **Databases.** Keep SQLite files with their `-wal`, `-shm` and `-journal` companions. Kumade copies these in the [active database stage](../acquisition-order.md). A live copy may change during acquisition.
- **Quarantine.** Kumade copies the original bytes. It does not restore, decrypt or run samples. A queue can hold files awaiting a decision. A Careto filename can also belong to legitimate software. Check the product’s detection history, timestamps and file hashes before drawing conclusions.
- **Limits.** The catalog targets specific paths. For example, it selects Wazuh `ossec.conf` and Nessus `nessusd.rules` separately from their logs. It omits Wazuh `client.keys` and `authd.pass`. Logs and settings can still contain sensitive information. Restrict access and consider [encrypted output](../output/zip.md#post-quantum-encryption).
- **Volumes.** The full selection must include the volume holding the files. Elastic can store the original under `.equarantine` on a different volume from the metadata. A secondary drive collected as NTFS metadata only will omit that folder. Supply the volume separately if needed. EFI policies require a source that exposes the files. Kumade does not mount an EFI partition for this option.
- **Check the results.** Product versions, custom paths, access protection and retention affect availability. Check `Coverage.csv`, `DiscoveryIssues.csv` and `Errors.csv`. Missing files alone do not establish that a product was absent or disabled.

## References

Adapted from Michael Abbassat’s [Windows Security reference](https://artefacts.sh/#windows?section=security), 2026-12-20, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Kumade groups paths by product, limits broad directory matches and adds database companions and vendor locations. Tests use synthetic paths and inert files.

- [Microsoft application control policy locations](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/windows-defender-application-control/deployment/disable-wdac-policies)
- [Elastic quarantine files and metadata](https://www.elastic.co/docs/solutions/security/configure-elastic-defend/configure-an-integration-policy-for-elastic-defend)
- [Kaspersky reports and backups](https://support.kaspersky.com/KESWin/11.5.0/en-US/178491.htm)
- [Tenable Nessus rules file](https://docs.tenable.com/nessus/Content/SettingsAdvanced.htm)
- [Wazuh agent log](https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/troubleshooting.html)
- [Wazuh agent configuration](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/)
- [Broadcom Carbon Black sensor logs](https://knowledge.broadcom.com/external/article/286973/where-are-the-sensor-logs-in-windows-sen.html)
