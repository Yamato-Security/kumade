# Windows servers

If you are investigating a request to a SharePoint server, start with the IIS access log. Add SharePoint ULS logs to see what the application recorded at that time. If the request points to a file in the layouts directory, collect the relevant pages too. Correlate timestamps, request IDs and file metadata before drawing conclusions.

## Choose the scope

| Selection | Default | What Kumade collects |
|---|---|---|
| [Server role artifacts](catalogue.md#server-roles) | **On** | IIS, HTTP.sys, ASP.NET, AD, AD CS, DHCP, DNS and selected SQL Server files. Other default categories collect Windows event logs, registry hives, Group Policy and SYSVOL. |
| [Additional server logs](catalogue.md#server-logs) · `--server-logs` | Off | 31 definitions for application logs, audit trails, job reports and traces. |
| [Server content](catalogue.md#server-content) · `--server-content` | Off | 16 definitions for settings, selected web files, named incident artifacts, database files, exports and builds. |

Each switch adds to the normal selection independently. The [collection wizard](../collection-wizard.md) shows file counts and estimated sizes when it finds matches. Type `?` to see the definitions in a group. [Custom collector](../commands/custom-collector.md) saves the same choices in a shortcut without examining the target.

A file can match multiple definitions. For example, a Delinea log under `inetpub` can already be covered by IIS. Leaving the additional group off allows IIS to select that file. An [explicit exclusion](policy.md#combine-selections) blocks the overlapping path. The total estimate and payload count each file once. Check `ArtifactIds` in `Manifest.jsonl` to see why Kumade copied it.

## Examples

Preview the normal plan with both additions. Check the estimated size and review `Plan-Files.csv` before collecting data.

```powershell
.\kumade.exe collect-test -w --server-logs --server-content --plan-format csv -o E:\Plans\Servers
```

Add application logs to a standard collection. The new content group stays off.

```powershell
.\kumade.exe collect -w --server-logs --zip E:\Evidence\ServerLogs.zip
```

Use `-a windows.server-logs` or `-a windows.server-content` to limit the disk plan to a group. Repeat `-a` for specific definitions. On live Windows, `-L` skips live inventory and `-P` skips the persistence hunt. This example selects the IIS family together with the two SharePoint definitions.

```powershell
.\kumade.exe collect -w -L -P -a windows.iis -a windows.server-logs.sharepoint -a windows.server-content.sharepoint -o E:\Evidence
```

Collect only the Exchange log definition from an [offline image](offline.md#disk-images). The same command accepts a raw DD image.

```powershell
.\kumade.exe collect -w -P -i D:\Images\Mail01.E01 -a windows.server-logs.exchange --zip E:\Evidence\Mail01.zip
```

## Product selections

Use the suffix in the second column after `windows.server-logs.` or `windows.server-content.`. A dash means there is no additional definition on that side. Check the [catalogue](catalogue.md#server-logs) for exact paths and wildcard scope.

| Product | Suffix | Logs | Content |
|---|---|---|---|
| AD FS / Entra | `entra` | Entra Connect, authentication and provisioning agents and the private network connector. AD FS event logs are in the default selection. | — |
| AD CS | `adcs` | — | CA installation policy (`CAPolicy.inf`). |
| ADSelfService Plus | `adselfservice` | Access and service logs. | Selected report, promotion and error pages, certificate and JAR. |
| Apache HTTP Server | `apache` | Access and error logs, including common XAMPP and WampServer layouts. | — |
| Azure IIS | `azure-iis` | Role instance site logs under `Resources/Directory`. | — |
| Cleo | `cleo` | Harmony, VLTrader and LexiCom. | Named host definitions and autorun files. |
| Commvault | `commvault` | ContentStore and Simpana service logs. | — |
| Confluence | `confluence` | Application and server logs. | — |
| CrushFTP | `crushftp` | Server log and rotations. | Named files under Windows Temp. |
| CyberArk | `cyberark` | Vault, PVWA, CPM and PSM. | Selected Vault settings. |
| Delinea | `delinea` | Secret Server, Distributed Engine and the RDP launcher. | — |
| Duo | `duo` | Authentication Proxy and Windows Logon. | — |
| Exchange | `exchange` | Client access, transport, message tracking and setup logs. | Outlook on the web compilation markers. |
| FileZilla Server | `filezilla` | Server logs. | Selected `settings.xml` files. |
| GoAnywhere MFT | `goanywhere` | Logs in the installation directory. | JSP pages and named Windows files. |
| Google Password Sync | `google-sync` | Service traces in two Windows service profiles. | — |
| ManageEngine | `manageengine` | Password Manager Pro, Access Manager Plus and PAM360. | — |
| MongoDB | `mongodb` | Service logs in standard and alternate layouts. | Selected WiredTiger data, catalog and journals. |
| MOVEit Transfer | `moveit` | Web, SSH and SFTP logs and older rotations. | Named ASPX pages in the web root. |
| NAKIVO | `nakivo` | Director backup and controller logs. | — |
| nginx | `nginx` | Server logs and rotations. | — |
| Okta | `okta` | AD, LDAP, RADIUS and Device Access agents. | — |
| Oracle | `oracle` | Listener, alert, audit and Data Pump logs. | Data Pump exports in selected dump directories. |
| Qlik Sense | `qlik` | Proxy and scheduler. | — |
| Redis | `redis` | — | Server configuration files. |
| SAP | `sap` | Java, ABAP security audit, gateway, ICM and SAProuter. | Portal JSP and work files, gateway and router rules. |
| ServiceNow | `servicenow` | MID Server agent and wrapper logs. | — |
| SharePoint | `sharepoint` | ULS traces for versions 15 and 16. | Named layout pages and scripts. |
| Splunk | `splunk` | Universal Forwarder logs. | — |
| TeamCity | `teamcity` | Server, authentication and activity logs. | Startup and project settings, plugins, build artifacts and named files. |
| Tomcat | `tomcat` | Request, Catalina and virtual host logs. | — |
| Veeam | `veeam` | Job, setup and restore audit logs. | Job metadata (`.vbm`) and named downloads. |
| Veritas Backup Exec | `veritas` | Job reports. | — |

## Limits and handling

- **Location matters.** The added definitions use named locations on each selected volume and in discovered profiles. They do not search every folder for names like `access.log` or resolve arbitrary product environment variables. For relocated stores, check the server configuration and use a [custom catalog](../commands/list-artifacts.md) with `--catalog`. Review `Coverage.csv` and `DiscoveryIssues.csv` before treating an empty result as evidence of absence.
- **Protect the output.** Logs can contain private URLs and identifiers. Settings, database files and build artifacts can contain secrets or customer data. Confirm authorization and free space, and use [encrypted output](../output/zip.md#post-quantum-encryption) when appropriate. The new groups omit dedicated key and account stores, AD FS and Entra sync databases, full backup sets and session recordings. Existing broad selections such as the IIS web root can still contain sensitive files.
- **File collection has limits.** A collected event log or registry hive may contain the record of interest. Kumade does not verify that record, run SQL queries, export vendor console reports or download data from remote repositories. A filename alone cannot establish compromise. A live database copy can be inconsistent. Preserve companion journals and validate a working copy before analysis.

## References

Selected paths adapted from Michael Abbassat’s [Windows Servers reference](https://artefacts.sh/#windows?section=servers) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). We substituted representative installation roots, grouped paths by product and separated logs from other files. See also [Exchange message tracking](https://learn.microsoft.com/en-us/exchange/mail-flow/transport-logs/message-tracking), [TeamCity data directories](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html), [GoAnywhere data locations](https://forum.goanywhere.com/viewtopic.php?t=1147), [ServiceNow MID Server locations](https://www.servicenow.com/docs/r/servicenow-platform/mid-server/mid-authentication-soap-requests.html) and [Veeam log locations](https://helpcenter.veeam.com/docs/vbr/userguide/logging.html).
