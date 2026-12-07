# About Kumade

Kumade (pronounced "Koo-Mah-Day" with slight emphasis on "Koo", not "Mah") is a free and open source Windows DFIR evidence collector.
"Kumade" directly translates to "Bear Hands" and means "Rake" in Japanese.
[Kumade are often sold at Shinto shrines for good fortune](https://www.kanpai-japan.com/japan-lifestyle/kumade) as they are believed to "rake in" good things for you.
In this case, Kumade is meant to rake in all of the evidence you need for analysis.

After collecting your evidence, you can then analyze it with other Yamato Security tools such as [Juntei](https://yamato-security.github.io/juntei/) and [Hayabusa](https://yamato-security.github.io/hayabusa/).

## What a collection does

Kumade discovers the selected volumes, 
plans the work, acquires supported files or raw NTFS streams and records
source observations, outcomes and hashes. The output includes payloads plus
manifests and coverage reports. Live Windows collections include live inventory
by default. Optional features add RAM capture with pagefiles and swapfile, VSS, YARA process scanning
and entropy-based PE collection.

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
