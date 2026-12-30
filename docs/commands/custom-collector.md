# `custom-collector`

Ask the collection questions and save a Windows shortcut that runs them.

Prepare a collection for someone else to run. Answer the collection questions once, and `custom-collector` saves a Windows shortcut (`.lnk`) that runs the same collection without questions. Keep the shortcut in the same folder as the Kumade program, for example on a USB drive or a network share. On the computer to collect from, open the shortcut and allow the administrator prompt.

```powershell
.\kumade.exe custom-collector
.\kumade.exe custom-collector -o E:\Kumade\Collect.lnk
```

The questions follow the [collection wizard](../collection-wizard.md) in the same order. Then the wizard asks where to save the results and how to start the shortcut. Each question shows its default in capitals, for example `(y/N/?)`. Press Enter to accept the default, enter `?` to explain the question, or enter `q` to cancel. Nothing on the computer that runs `custom-collector` is checked or discovered, so the wizard shows no size estimates. It also runs on Linux and macOS.

File and process scans are optional. The shortcut saves each [YARA Forge bundle choice](../collection/policy.md#choose-yara-forge-bundles). A target with a different embedded pack may need network access to download the selected bundle.

The shortcut runs `collect --no-wizard --pause-on-exit` with the flags for your answers. `--pause-on-exit` keeps the console window open at the end, so the person who opened it can read the results. Before saving the file, `custom-collector` shows the command and checks that it parses.

- **ZIP and directory output** accept a local folder such as `E:\Evidence` or a network share such as `\\server\share\Evidence`. For a directory, specify the full path. For ZIP, press Enter to save in `Kumade-Results` beside the program.
- **[ZIP encryption](../output/zip.md#post-quantum-encryption)** is optional. Supply the post-quantum age public key or its file when creating the shortcut. The shortcut embeds the validated public key as `--zip-recipient`, so the collection computer needs no key file. Create a new shortcut when rotating keys.
- **VHDX and E01** require a local drive on the computer being collected. If the program runs from a share, enter a local path. The default folder beside the program works only on a local drive. Kumade checks the destination again at launch because a drive letter can point to a share.
- **[Package the image](../output/zip.md#packaging-images)** in one ZIP when prompted. Answer Yes to the next question to encrypt it. Both questions default to No. Format the collection drive as NTFS for a ZIP. A plain VHDX or E01 also works on exFAT. A VHDX ZIP needs free space of at least twice the collection size.
- **SFTP** asks for the receiver, account, host-key fingerprint, port and remote upload folder. Also enter an existing staging folder such as `E:\Staging` on an external NTFS drive attached to the target computer. Kumade uses it for protected upload metadata (`--sftp-staging-dir`). With RAM capture, the same folder also holds the dump (`--memory-staging-dir`). Allow enough space for the dump. Without RAM, you can use Windows TEMP if you explicitly accept writing to the source volume (`--allow-same-volume-output`). These writes can overwrite recoverable evidence. Kumade prompts for the SFTP password at launch and never saves it in the shortcut. S3 requires credentials from environment variables and is unavailable in this wizard.
- **Low priority** adds [`--low-priority`](../collection-wizard.md#low-priority) to the shortcut. The target uses at most two acquisition workers and still shows progress. This choice has no effect on the computer creating the shortcut.
- **Case information** comes after the worker count, as in the [collection wizard](../collection-wizard.md#case-information). The shortcut stores the case ID, examiner name and notes in its command line as `--case`, `--examiner` and `--note`, so every collection it starts records the same details. Anyone who can read the shortcut or see the target's process list can read them. Make a new shortcut for each case. Windows replaces `%NAME%` with an environment variable when it opens a shortcut, so the wizard refuses `%` in these fields. For a ZIP, VHDX, E01 or directory destination, the wizard also offers `--case-in-name`.
- **Disk swapfile** controls the disk pass. With RAM enabled, Kumade still captures the active swapfile alongside RAM. To skip both copies, run `collect` directly with `--no-swapfile`.
- **Run as administrator** is on by default. Verify the program and its location before approving elevation. If you turn this off, right-click the shortcut and choose **Run as administrator**.
- **Program name** must be a valid Windows executable name such as `kumade.exe`, using up to 255 ASCII characters. Use the Windows build for the computer being collected.

Kumade saves the shortcut as **read-only** so Windows cannot replace the relative target with the path it used on the first computer. Keep the shortcut beside the trusted program. If a copy or archive tool drops the read-only attribute, restore it in Windows Properties before the first launch. If you already opened a writable copy, generate a fresh shortcut before moving it. RAM capture also requires DumpIt in `tools\DumpIt` beside the program. See [RAM acquisition](../memory-acquisition.md).

Kumade asks before replacing an existing shortcut. It writes the new shortcut separately, then replaces the directory entry so other files linked to the original keep their contents.

## Full command help

Snapshot from `kumade 1.3.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show full help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.3.0

    Ask the collection questions and save a Windows shortcut that runs them

    Usage: kumade custom-collector [OPTIONS]

    Options:
      -o, --output <FILE>  Save the shortcut to this .lnk file instead of asking where to save it
      -h, --help           Print help
    ```

[Download plain-text help](help/custom-collector.txt).
