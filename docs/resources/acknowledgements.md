# Acknowledgements

Kumade is an independent Rust implementation. Some catalog locations, detection
rules and persistence checks are adapted, under their licenses, from the sources
listed in [Adapted content](#adapted-content). The reference projects
inform acquisition coverage and validation; naming a reference does not imply that
its code was copied or that Kumade has demonstrated feature parity.

## Adapted content

- [artefacts.sh](https://artefacts.sh/) by Michael Abbassat, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/): locations for the optional [AI assistant](../collection/ai-assistants.md), [application](../collection/apps.md) and [communication](../collection/comms.md) groups. Kumade groups them by product, narrows the paths and adds database companion files.
- [Sigma](https://github.com/SigmaHQ/sigma), created by Florian Roth and Thomas Patzke and maintained by the SigmaHQ community: the rule format, 13 generic webserver rules and the Exchange and SharePoint rules adapted for IIS logs, under the Detection Rule License 1.1. The rules reach `sigma-scan` through [iis-sigma-rules](https://github.com/Yamato-Security/iis-sigma-rules), which Juntei also uses.
- IIS detection authors: BLuef0x27's [IIS2Bleed and NemesIIS detection kit](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit) (Apache 2.0), OffSeq's [nemesiis-check](https://github.com/offseq/nemesiis-check) (MIT), Lars Ostmann's [detections](https://github.com/uniqu3-us3r/Detections) (MIT) and Axon Consulting Services' [IIS2heal](https://github.com/axoncs/IIS2heal) (MIT). The IIS2Bleed correlation follows the research published by [Equixly](https://equixly.com/blog/2026/12/08/iis2bleed-cve-2026-145705-how-an-http-sys-crash-became-rce-on-iis/) and on [iis2bleed.com](https://iis2bleed.com/). The [Sigma rule sources](https://github.com/Yamato-Security/kumade/blob/main/THIRD_PARTY_NOTICES/sigma/README.md) describe each adaptation.
- [PyrsistenceSniper](https://github.com/Hexastrike/PyrsistenceSniper) by Hexastrike (MIT): the check catalogue and default profile of `hunt-persistence`, including its snapshot of [LOLBAS Project](https://lolbas-project.github.io/) binary names. Kumade's engine is ported from Juntei's persistence hunter, which adapted them.

## Reference projects

- [Washizukami Collector](https://github.com/tadmaddad/Washizukami-Collector): Windows triage collection and deployment reference.
- [CDIR](https://github.com/CyberDefenseInstitute/CDIR): Windows first-response and raw acquisition reference.
- [triage-collector](https://github.com/herosi/triage-collector): expanded collection paths and memory/paging workflow reference.
- [Velociraptor](https://docs.velociraptor.app/): live-response artifact references; individual inventory definitions retain their source links.
- [Volatility 3](https://github.com/volatilityfoundation/volatility3) and Magnet Forensics' [Z2Dmp](https://github.com/MagnetForensics/Z2Dmp): crash-dump and compressed `.zdmp` layout references for memory acquisition.
- [MemProcFS](https://github.com/ufrisk/MemProcFS) by Ulf Frisk: reference for analyzing captured RAM together with paging files.
- [libewf](https://github.com/libyal/libewf) and [Sleuth Kit](https://www.sleuthkit.org/): independent E01/filesystem validation tools.
- [ntfs-3g](https://github.com/tuxera/ntfs-3g): independent NTFS validation.

## Libraries, providers and ecosystem

- [Boreal](https://github.com/vthib/boreal) evaluates YARA rules. [YARA Forge](https://yarahq.github.io/), created by Florian Roth, provides the optional rule packages. Rules retain their original authors and licenses.
- [sigma-rust](https://github.com/Yamato-Security/sigma-rust), Yamato Security's fork of Johannes Pohl's [sigma-rust](https://github.com/jopohl/sigma-rust), evaluates the IIS rules, including correlation rules.
- Post-quantum ZIP encryption uses the [age](https://age-encryption.org/) format, designed by Filippo Valsorda and Ben Cartwright-Cox, through the Rust crate from Jack Grigg's [rage](https://github.com/str4d/rage).
- Omer Ben-Amram's [evtx](https://github.com/omerbenamram/evtx) reads the event logs behind persistence change times. The 32-bit x86 build uses the [hayabusa-evtx](https://github.com/Yamato-Security/hayabusa-evtx) fork.
- [ntfs](https://github.com/ColinFinck/ntfs) supports read-only NTFS parsing.
- [Juntei](https://yamato-security.github.io/juntei/): the persistence engine and the IIS log reader of `sigma-scan` are ported from it.
- Yamato Security's parsers:
    - [ys-e01-parser](https://github.com/Yamato-Security/ys-e01-parser) supplies native EWF functionality.
    - [ys-vhdx-parser](https://github.com/Yamato-Security/ys-vhdx-parser) reads NTFS volumes in E01 and raw disk images.
    - [ys-registry-parser](https://github.com/Yamato-Security/ys-registry-parser) reads registry hives, including transaction logs and deleted keys.
    - [ys-lnk-parser](https://github.com/Yamato-Security/ys-lnk-parser), a fork of Sootmark's [shell](https://github.com/Sootmark/shell), reads startup and Start menu shortcuts.
    - [ys-ntfs-parser](https://github.com/Yamato-Security/ys-ntfs-parser) reads change times from a collected `$MFT`.
- [russh](https://github.com/Eugeny/russh) and [russh-sftp](https://github.com/AspectUnk/russh-sftp) supply SSH/SFTP protocol components.
- Microsoft documents the Windows/VSS APIs; externally supplied DumpIt remains a separately licensed provider and is not bundled.
- [Material for MkDocs](https://squidfunk.github.io/mkdocs-material/) powers this documentation, following the Hayabusa/Juntei site conventions.

## Test data

- The offline IIS rule test replays the IIS2Bleed capture in Splunk's [attack_data](https://github.com/splunk/attack_data) (Apache 2.0), OffSeq's [nemesiis-check](https://github.com/offseq/nemesiis-check) fixtures and the example log in swiru95's [nemesiis-scan](https://github.com/swiru95/nemesiis-scan). Juntei's copy of the log reader was also checked with the synthetic W3C logs in Pretera's [nemesiis-toolkit](https://github.com/Pretera/nemesiis-toolkit). Soufiane Tahiri's [IIS2Bleed lab](https://github.com/soufianetahiri/iis2bleed-nemesiis-iocs) shows that IIS can log the range reads as 200 rather than 206.
- The persistence tests use a `$MFT` sample from Omer Ben-Amram's [mft](https://github.com/omerbenamram/mft) repository, a `SYSTEM` hive from Andrew Rathbun's [DFIR Artifact Museum](https://github.com/AndrewRathbun/DFIRArtifactMuseum) and a scheduled task event log from Michel de Crevoisier's [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack).

The repository's [third-party notices](https://github.com/Yamato-Security/kumade/tree/main/THIRD_PARTY_NOTICES)
and [fixture provenance](https://github.com/Yamato-Security/kumade/blob/main/tests/fixtures/SOURCES.md)
record dependency and test-data terms. The [reference-tool comparison](../tool-comparison.md)
explains the original design research and reviewed revisions.
