---
hide:
  - toc
---

# Kumade

**v1.0.0 — Official Release**

<div class="km-hero" markdown>

![Kumade — Windows triage collector](assets/kumade-golden-waves.png){ .km-hero-art width="1254" height="1254" }

<p class="tagline"><strong>Windows evidence collection by Yamato Security.</strong><br>
Collect Windows forensic artifacts, preserve live-response context, and deliver evidence
for investigation with Hayabusa, Takajo and Juntei.</p>

<div class="km-cta" markdown>
[Get started](getting-started/index.md){ .md-button .md-button--primary }
[Common use cases](getting-started/common-use-cases.md){ .md-button }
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

-   :material-access-point-network:{ .lg .middle } __Live response__

    ---

    Preserve running processes, network connections, DNS cache, accounts,
    services, security settings and regional configuration.

    [Explore live inventory](live-info.md)

-   :material-memory:{ .lg .middle } __RAM and pagefiles__

    ---

    Opt into an external DumpIt provider, acquire RAM first, and capture active
    pagefiles alongside it.

    [Capture memory](memory-acquisition.md)

-   :material-package-variant-closed:{ .lg .middle } __Local and remote output__

    ---

    Save to a directory, NTFS VHDX or compressed E01. Send evidence remotely
    with SFTP or use Amazon S3 for resumable hybrid delivery.

    [Choose an output](output/index.md)

-   :material-radar:{ .lg .middle } __Optional hunting__

    ---

    Scan [files](commands/scan-files.md) and live process memory with YARA.
    Collect matching files or investigate high-entropy PE binaries. Collections
    also [hunt persistence](commands/hunt-persistence.md) and collect the files it starts.

    [Compare the scans](getting-started/choose-options.md)

-   :material-shield-check:{ .lg .middle } __Verify and review__

    ---

    Check stored hashes and metadata seals, then review partial, failed,
    absent and excluded evidence explicitly.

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
