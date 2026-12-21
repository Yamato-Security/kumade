# Windows account activity

If a workstation may have been used to administer a cloud account, start with Windows logons. Compare the SID, profile directory and time with evidence from the client that was used. An alias can name a production environment even if nobody on that machine ever signed in to it.

## Choose the scope

| Optional switch | Definitions | Evidence |
|---|---|---|
| [`--account-logs`](catalogue.md#account-logs) | 6 | Selected Windows security and identity event channels, plus logs from 1Password, SnowSQL, Salesforce, Google Cloud and Azure CLI. |
| [`--account-profiles`](catalogue.md#account-profiles) | 8 | Selected client preferences and aliases, including KeePass, KeePassXC, Oracle, GitHub, Salesforce, Azure, Google Cloud, AWS and OCI. |
| [`--account-history`](catalogue.md#account-history) | 4 | AWS CLI history with SQLite recovery files, SnowSQL history, Azure CLI command logs and a few specifically named temporary files. |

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

Correlate command times and the selected subscription with provider audit records. Failed or locally rejected commands can also appear in history. Temporary files named `execute.bat` and `__output` have legitimate uses. Check the creator and timestamps before attributing them to a tool.

## Protect the results

All three groups can contain private information, including secrets embedded in logs, arguments or configuration files. Limit access to the results. The new groups do not select password vaults, dedicated key files or token caches, and they do not enable `--dpapi`. Other selections can overlap. The standard collection already covers some developer settings and registry data. A full package selection can include authentication state.

## References

Kumade adapts locations from Michael Abbassat’s [Windows Accounts reference](https://artefacts.sh/#windows?section=accounts) (20 December 2026, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). The catalog limits broad searches, separates optional groups and includes additional layouts and synthetic tests.

- [AWS CLI history and data protection](https://docs.aws.amazon.com/cli/latest/userguide/data-protection.html)
- [Azure CLI configuration](https://learn.microsoft.com/cli/azure/azure-cli-configuration)
- [SnowSQL configuration](https://docs.snowflake.com/en/user-guide/snowsql-config)
- [GitHub CLI configuration directory](https://cli.github.com/manual/gh_help_environment)
- [KeePass configuration locations](https://keepass.info/help/base/configuration.html)
