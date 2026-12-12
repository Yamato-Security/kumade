# About Kumade

Kumade is a free, open-source **Windows live response triage and evidence collection tool** by Yamato Security. You can investigate a suspected compromise on a running machine and decide which evidence to preserve.

Kumade (pronounced **Koo**-mah-day) means “rake” in Japanese. The characters 熊手 literally mean “bear’s paw.” Just as [kumade sold at Shinto shrines](https://www.kanpai-japan.com/japan-lifestyle/kumade) are said to rake in good fortune, Kumade gathers evidence for your investigation.

## Investigate a suspicious connection

Suppose a workstation is connecting to an unfamiliar IP address. From an elevated PowerShell window, save a small [live inventory](../commands/live-info.md) to an external drive before deciding whether to start a full collection.

```powershell
.\kumade.exe live-info --dataset TcpConnections --dataset Processes -t csv -o E:\Evidence\HOST01-Live
```

1. Open `LiveInfo\TcpConnections.csv` under the output directory. Find the IP in `RemoteAddress` and check `RemotePort`, `OwningProcess` and `ExecutablePath`.
2. Match `OwningProcess` to `ProcessId` in `LiveInfo\Processes.csv`. Check that `ProcessCreationTimeUtc` and `CreationTimeUtc` agree because Windows can reuse process IDs. Review `ParentProcessId` and `CommandLine`.
3. If the process is still running, [scan its memory](../commands/scan-processes.md) with YARA. You can also [scan the executable on disk](../commands/scan-files.md) even after the process exits.

Check the scan coverage and the surrounding activity. A match warrants investigation, and a scan with no matches cannot rule out compromise. If you need more context, [collect evidence](../commands/collect.md) for analysis in [Juntei](https://yamato-security.github.io/juntei/) and [Hayabusa](https://yamato-security.github.io/hayabusa/).

## What a collection does

Kumade discovers the selected volumes,
plans the work, acquires supported files or raw NTFS streams and records
source observations, outcomes and hashes. The output includes payloads plus
manifests and coverage reports. Live Windows collections include live inventory
by default. Optional features add RAM capture with pagefiles and swapfile, VSS,
YARA scans of process memory and files, and entropy-based PE collection.

Default live collection checks the selected catalogue families on all discovered
local fixed volumes. It is not a recursive backup of every file. Application
locations, access restrictions, host roles and Windows versions affect coverage.

## Design goals

- **FOSS:** Kumade is free and open source!
- **Minimal effect on target system:** It does not call built-in tools or commands and is just a single binary to place on the system.
- **Well-balanced defaults:** The default settings should give you the majority of important data without much impact to the machine.
- **Volatility-aware order:** Acquire RAM first when requested, then fast live state and hot disk artifacts before slower work.
- **Standalone collector:** You can run Kumade without relying on any third-party library or tool except for RAM capture which requires an external DumpIt toolkit.
- **Remote collection:** Not just collecting to an external drive, you can remotely send data via SFTP or upload to a S3 bucket.
- **Highly customizable:** There are a ton of options to customize the collection to your specific needs.

Read [capabilities and limits](capabilities.md), then choose a
[first collection](../getting-started/first-collection.md).
