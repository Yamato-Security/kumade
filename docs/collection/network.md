# Windows network

To investigate a possible VPN connection, start with `--network-logs`. Compare connection attempts, acknowledgements and disconnects with the Windows event timeline. Add profiles only if you need to check which gateways or tunnels were configured. A saved profile alone cannot establish that a connection succeeded.

## Choose the scope

| Choice | Default | Evidence |
|---|---|---|
| [Standard collection](index.md) | On | Windows event logs, registry hives, SetupAPI logs, Windows network configuration, firewall traffic logs and the Cryptnet cache. |
| [Network logs](catalogue.md#network-logs) · `--network-logs` | Off | 16 definitions for client diagnostics, device history, selected Windows events, traces and cache metadata. |
| [Network profiles](catalogue.md#network-profiles) · `--network-profiles` | Off | 8 definitions for selected settings, profiles and scanner files. VPN profiles can contain embedded keys. |
| [Print jobs](catalogue.md#print-jobs) · `--print-jobs` | Off | 2 definitions for print queue metadata and document contents. |
| [Mobile backups](catalogue.md#mobile-backups) · `--mobile-backups` | Off | 1 definition for local Apple device backups. These can be large and contain private messages and photos. |

Each switch **adds** to the current disk selection. To restrict disk acquisition, use `-a windows.network-logs`, `-a windows.network-profiles`, `-a windows.print-jobs` or `-a windows.mobile-backups`. Repeat `-a` for multiple groups or individual IDs. The original `windows.network` selection still covers Windows network settings, including WLAN profiles, even with the new options off.

The [wizard](../collection-wizard.md) estimates sizes and file counts. Type `?` for details. When a file matches multiple selections, the transfer total counts it once. The `ArtifactIds` field in `Manifest.jsonl` records the matching selections. A [custom collector](../commands/custom-collector.md) saves your choices without scanning the target in advance.

## Examples

On Windows, open PowerShell as administrator. Preview all four additions on an external drive. Check `Plan-Files.csv` for large backups and files outside the investigation scope.

```powershell
.\kumade.exe collect-test -w --network-logs --network-profiles --print-jobs --mobile-backups --plan-format csv -o E:\Plans\Network
```

Add network diagnostics to the default acquisition. Print jobs and phone backups stay off.

```powershell
.\kumade.exe collect -w --network-logs --zip E:\Evidence\Network.zip
```

Collect just OpenVPN and GlobalProtect logs on a live Windows endpoint. `-L` skips live inventory and `-P` skips persistence hunting and related files.

```powershell
.\kumade.exe collect -w -L -P -a windows.network-logs.openvpn -a windows.network-logs.globalprotect -o E:\Evidence\VpnLogs
```

From a [DD or E01 image](offline.md#disk-images), collect PrintService events and job metadata while leaving document spool data out.

```powershell
.\kumade.exe collect -w -P -i D:\Images\Host.E01 -a windows.network-logs.printservice -a windows.print-jobs.shadow -o E:\Evidence\PrintHistory
```

## Network clients

Use the IDs below with `-a`. The [catalogue](catalogue.md#network-logs) lists the exact paths. Broad product folders in the reference are narrowed to relevant subdirectories and file types. A dash means this group has no separate selector for that product.

| Product | Logs | Profiles | Scope |
|---|---|---|---|
| Cisco AnyConnect / Secure Client | `windows.network-logs.cisco` | `windows.network-profiles.cisco` | Client logs and VPN profile XML for both generations. |
| ExpressVPN | `windows.network-logs.expressvpn` | — | Selected log and diagnostic text filenames in the roaming profile. |
| FortiClient | `windows.network-logs.forticlient` | — | User and installation trace folders. |
| GlobalProtect | `windows.network-logs.globalprotect` | — | Current and rotated installation and per-user logs. |
| Ivanti / Pulse Secure | `windows.network-logs.ivanti` | — | System, user and setup logs. |
| Mullvad VPN | `windows.network-logs.mullvad` | `windows.network-profiles.mullvad` | Client and daemon logs, plus selected settings files. |
| OpenVPN | `windows.network-logs.openvpn` | `windows.network-profiles.openvpn` | GUI, service and Connect logs. The profile selection covers `.ovpn` files, including `config-auto`. Separate key and password files are outside this selector. |
| Proton VPN | `windows.network-logs.protonvpn` | `windows.network-profiles.protonvpn` | Current and older client logs, service logs, settings, profiles, recent connections and server lists. |
| WireGuard | — | `windows.network-profiles.wireguard` | Only protected `.conf.dpapi` profiles. Plain `.conf` files are excluded. |
| Zscaler | `windows.network-logs.zscaler` | — | Selected user logs and the machine log folder. |

Logs may identify users, addresses and internal hosts. Profiles may contain secrets. Restrict access to the destination and copies of the collection plan. Kumade copies matching files without importing profiles or decrypting data. For custom locations, use a [custom catalog](../commands/list-artifacts.md) with `--catalog`. Check `Coverage.csv` and `DiscoveryIssues.csv` before interpreting missing results.

## Windows and device records

- `windows.network-logs.firewall` collects firewall traffic logs and the rule change channel. `windows.network-logs.wlan` covers WLAN AutoConfig events. Compare them with `windows.network-profiles.wlan` for saved Wi-Fi profiles and `windows.network-profiles.hosts` for local name resolution and service tables.
- `windows.network-logs.devices` includes the SetupAPI logs under `Windows/inf` and selected Kernel-PnP and DriverFrameworks events. The pre-Vista `Windows/setupapi.log` location is excluded. `windows.network-logs.delivery-optimization` selects Delivery Optimization ETL traces.
- `windows.network-logs.cryptnet` selects URL cache metadata. Use the existing `windows.cryptnet` for cached content and certificate stores. `windows.network-logs.apple` collects Apple device associations and crash reports independently of device backups.
- `windows.network-profiles.softperfect` looks for `netscan.xml` at the source root, in named SoftPerfect directories and in selected tools, temporary, desktop, document and download locations. A portable copy can be anywhere. In Documents, the search is limited to the folder itself and one level under `Tools`, `SoftPerfect*` or `netscan*`. To check a known folder, pass it directly as a directory source. This avoids scanning every folder on every drive during a size estimate.

```powershell
.\kumade.exe collect -w -P -d D:\Portable\Scanner -a windows.network-profiles.softperfect -o E:\Evidence\Scanner
```

For registry evidence such as network profiles, proxy settings, drive mappings and shares, include `windows.registry.system` and `windows.registry.profiles` in a focused plan. The standard collection already includes them. The 78 registry references in the source map to `SYSTEM`, `SOFTWARE` and user `NTUSER.DAT` hives. Kumade preserves those files. Check the actual keys and values separately.

## Print jobs and mobile backups

`windows.network-logs.printservice` selects the PrintService operational event log. The print queue can change while collection runs. Kumade prioritizes `windows.print-jobs.shadow` (`.SHD` job metadata) and `windows.print-jobs.spool` (`.SPL` print data) with [active queues](../acquisition-order.md). The spooler may already have removed completed jobs. A queued job alone does not prove the document reached a printer.

`windows.mobile-backups.apple` copies local `MobileSync/Backup` trees under `%APPDATA%/Apple Computer`, `%APPDATA%/Apple` and `%USERPROFILE%/Apple` during bulk collection. It does not connect to a phone, download cloud backups or decrypt backup contents.

## References

Adapted from Michael Abbassat’s [Windows Network reference](https://artefacts.sh/#windows?section=network), 2026-12-20, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Kumade groups related files, narrows broad paths, adds product variants and uses synthetic examples for testing.

- [Microsoft SetupAPI text logs](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-text-logs)
- [Microsoft Windows setup log locations](https://learn.microsoft.com/en-us/troubleshoot/windows-client/deployment/windows-setup-log-file-locations)
- [Cisco Secure Client deployment and profile locations](https://www.cisco.com/c/en/us/td/docs/security/vpn_client/anyconnect/Cisco-Secure-Client-5/admin/guide/b-cisco-secure-client-admin-guide-5-1/deploy-anyconnect.html)
- [OpenVPN configuration locations](https://community.openvpn.net/Pages/Easy%20Windows%20Guide)
- [Proton VPN for Windows data locations](https://github.com/ProtonVPN/win-app/blob/master/src/Configurations/ProtonVPN.Configurations/Defaults/DefaultConfiguration.cs)
- [WireGuard for Windows configuration store](https://git.zx2c4.com/wireguard-windows/tree/conf/store.go)
- [GlobalProtect log rotation](https://docs.paloaltonetworks.com/globalprotect/administration/globalprotect-apps/deploy-the-globalprotect-app-software/view-and-collect-globalprotect-logs/configure-globalprotect-app-log-file-count)
- [Apple local backup locations](https://support.apple.com/108809)
