---
hide:
  - toc
---

# Kumade

**v1.3.0 — Christmas Release**

<div class="km-hero" markdown>

![Kumade — Windows live response triage and evidence collection tool](assets/kumade-golden-waves.png){ .km-hero-art width="1254" height="1254" }

<p class="tagline"><strong>Windows live response triage and evidence collection tool by Yamato Security.</strong><br>
Check a running Windows machine for signs of compromise. Review processes and connections,
scan memory and files with YARA, and preserve evidence for further investigation.</p>

<div class="km-cta" markdown>
[Get started](getting-started/index.md){ .md-button .md-button--primary }
[Common use cases](getting-started/common-use-cases.md){ .md-button }
[Try a sample report](output/sample-report.html){ .md-button target="_blank" rel="noopener" }
[Command reference](commands/index.md){ .md-button }
[Benchmarks](benchmarks/index.md){ .md-button }
[Compare collectors](tool-comparison.md){ .md-button }
</div>

</div>

## Start with the evidence you need

<div class="grid cards" markdown>

-   :material-folder-search:{ .lg .middle } __Artifact collection__

    ---

    Collect the shipped artifact families across selected volumes and profiles,
    including supported locked files and NTFS metadata.

    [Browse the catalogue](collection/catalogue.md)

-   :material-access-point-network:{ .lg .middle } __Live response triage__

    ---

    Use [`live-info`](commands/live-info.md) to see which process owns a suspicious
    connection. Check its command line, parent process and startup entries.

    [Investigate a suspicious connection](overview/index.md#investigate-a-suspicious-connection) · [View live datasets](live-info.md)

-   :material-memory:{ .lg .middle } __RAM and pagefiles__

    ---

    Opt into an external DumpIt provider, acquire RAM first, and capture active
    pagefiles alongside it.

    [Capture memory](memory-acquisition.md)

-   :material-package-variant-closed:{ .lg .middle } __Local and remote output__

    ---

    Save to a directory, [ZIP with optional encryption](output/zip.md), NTFS VHDX or compressed E01. Create a separate [HTML summary](output/html-summary.md). Send evidence remotely
    with SFTP or use Amazon S3 for resumable hybrid delivery.

    [Choose an output](output/index.md)

-   :material-radar:{ .lg .middle } __Persistence and YARA scans__

    ---

    By default, `collect` [hunts for persistence](commands/hunt-persistence.md) and
    saves files referenced by suspicious entries. Run YARA scans on
    [files](commands/scan-files.md) or [process memory](commands/scan-processes.md)
    independently, or use `collect --scan-files` to preserve matching files.

    [Compare the scans](getting-started/choose-options.md)

-   :material-shield-check:{ .lg .middle } __Verify and review__

    ---

    Verify hashes and check for missing evidence before analyzing the results with Hayabusa, Takajo and Juntei.

    [Understand verification](output/verification.md)

</div>

## A practical first collection

From an elevated Windows PowerShell terminal, with an evidence destination on `E:`:

```powershell
.\kumade.exe check-support
.\kumade.exe collect -o E:\Evidence
```

The second command opens the collection wizard. For unattended collection with
feature defaults, use `collect --no-wizard -o E:\Evidence`. RAM, VSS, entropy and
YARA scans are opt-in. See the [first-collection guide](getting-started/first-collection.md) for more information.
