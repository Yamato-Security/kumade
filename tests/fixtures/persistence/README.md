# Persistence engine test fixtures

The persistence engine's unit tests come from Juntei's `persistence-hunter`.
These files are the public test data those tests read, copied from Juntei's
`test_files/`. They contain public laboratory data, not private case evidence.

| File | Source | License |
| --- | --- | --- |
| `MFT` | The first 1,024 entries (1 MiB) of `samples/MFT` from Omer Ben-Amram's [mft](https://github.com/omerbenamram/mft) repository, a Windows XP-era `$MFT` | MIT (`MFT-LICENSE-MIT`) or Apache-2.0 |
| `SYSTEM.gz` | `SYSTEM` from the [DFIR Artifact Museum](https://github.com/AndrewRathbun/DFIRArtifactMuseum)'s `Windows/Registry/Win11/RathbunVM/RathbunVM_W11RegistryHives.7z`, gzipped | MIT (`DFIR-ARTIFACT-MUSEUM-LICENSE-MIT`) |
| `task-creation.evtx` | The unmodified [`ID4688-4698 Persistent scheduled task with SYSTEM privileges creation.evtx`](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack/blob/master/TA0002-Execution/T1053.005-Scheduled%20Task/ID4688-4698%20Persistent%20scheduled%20task%20with%20SYSTEM%20privileges%20creation.evtx) from mdecrevoisier's EVTX-to-MITRE-Attack collection | CC0 1.0 (`LICENSE-CC0.txt`) |
