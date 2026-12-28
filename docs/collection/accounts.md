# Windows account activity

If a workstation may have been used to administer a cloud account, start with Windows logons. Compare the SID, profile directory and time with evidence from the client that was used. An alias can name a production environment even if nobody on that machine ever signed in to it.

## Choose the scope

| Optional switch | Definitions | Evidence |
|---|---|---|
| [`--account-logs`](catalogue.md#account-logs) | 6 | Selected Windows security and identity event channels, plus logs from 1Password, SnowSQL, Salesforce, Google Cloud and Azure CLI. |
| [`--account-profiles`](catalogue.md#account-profiles) | 8 | Selected client preferences and aliases, including KeePass, KeePassXC, Oracle, GitHub, Salesforce, Azure, Google Cloud, AWS and OCI. |
| [`--account-history`](catalogue.md#account-history) | 3 | AWS CLI history with SQLite recovery files, SnowSQL history and Azure CLI command logs. |

These groups are off by default. `--account-logs` adds to the usual disk selection. `-a windows.account-logs` selects that group. A file selected by several definitions is copied once. The [wizard](../collection-wizard.md) estimates size before acquisition. The same choices are available in [custom-collector](../commands/custom-collector.md), where the target size is unknown.

## Start with Windows evidence

Standard disk collection already includes Windows event logs, registry hives and their recovery files. For a smaller first pass, limit the disk selection to the Security, Directory Service, NTLM, AAD, User Device Registration and User Profile Service channels that are present. The following example also skips live inventory (`-L`) and persistence file collection (`-P`).

```powershell
.\kumade.exe collect -w -L -P -a windows.account-logs.events -o E:\SignIns
```

For profile attribution, keep the broader standard selection. The `ProfileList` entries in the SOFTWARE hive map SIDs to local profile paths. A plan containing a hive does not verify that an individual registry value exists. An empty event channel may mean logging was disabled or events have rolled over.

## Check the client trail

Preview the logs and settings first. If command history is authorized, collect only the relevant client history in a separate pass. AWS CLI history is optional on the source. It may contain request parameters and responses. The database and its SQLite sidecars are acquired together in the active database stage.

```powershell
.\kumade.exe collect-test -w --account-logs --account-profiles -o E:\Plan
.\kumade.exe collect -w -L -P -a windows.account-history.aws -o E:\ClientHistory
```

Correlate command times and the selected subscription with provider audit records. Failed or locally rejected commands can also appear in history.

## Protect the results

Restrict access to the results. Logs, command arguments and configuration files can contain secrets. None of these three groups selects password vaults, dedicated key files or token caches, or enables `--dpapi`. The standard collection includes some developer settings and registry data. A full package selection may also include authentication state.

Kumade tags `Accounts.DPAPI` (`windows.dpapi`) as `Sensitive`. This separate group covers DPAPI master keys, `CREDHIST`, Credential Manager files, Windows Vault files and the `Local State` files where Chromium browsers and Electron apps keep their DPAPI-protected key, for every user, SYSTEM and the service accounts. It is off by default. If you select all artifacts, use `--exclude-category Accounts.DPAPI` to omit this group or `--exclude-sensitivity Sensitive` to omit all groups with that tag. Review the plan before collecting. The tag filter cannot remove secrets embedded in other files.

Juntei's `parse-dpapi` reads a collection made with `-k`. The standard collection already has the other files it reads: the WLAN profiles, and the `SYSTEM` and `SECURITY` hives with their logs, which hold the `DPAPI_SYSTEM` key that opens SYSTEM's master keys. With a user's password or the domain backup key, it opens that user's master keys and the credentials, vaults and browser keys they protect.

## References

Kumade adapts locations from Michael Abbassat’s [Windows Accounts reference](https://artefacts.sh/#windows?section=accounts) (20 December 2026, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). The catalog limits broad searches, separates optional groups and includes additional layouts and synthetic tests.

- [AWS CLI history and data protection](https://docs.aws.amazon.com/cli/latest/userguide/data-protection.html)
- [Azure CLI configuration](https://learn.microsoft.com/cli/azure/azure-cli-configuration)
- [SnowSQL configuration](https://docs.snowflake.com/en/user-guide/snowsql-config)
- [GitHub CLI configuration directory](https://cli.github.com/manual/gh_help_environment)
- [KeePass configuration locations](https://keepass.info/help/base/configuration.html)
