# `create-shortcut`

Ask the collection questions and save a Windows shortcut that runs them.

Prepare a collection for someone else to run. Answer the collection questions once, and `create-shortcut` saves a Windows shortcut (`.lnk`) that runs the same collection without questions. Keep the shortcut in the same folder as the Kumade program, for example on a USB drive or a network share. On the computer to collect from, open the shortcut and allow the administrator prompt.

```powershell
.\kumade.exe create-shortcut
.\kumade.exe create-shortcut -o E:\Kumade\Collect.lnk
```

The questions follow the [collection wizard](../collection-wizard.md) in the same order. Then the wizard asks where to save the results and how to start the shortcut. Each question shows its default in capitals, for example `(y/N/?)`. Press Enter to accept the default, enter `?` to explain the question, or enter `q` to cancel. Nothing on the computer that runs `create-shortcut` is checked or discovered, so the wizard shows no size estimates. It also runs on Linux and macOS.

The shortcut runs `collect --no-wizard --pause-on-exit` with the flags for your answers. `--pause-on-exit` keeps the console window open at the end, so the person who opened it can read the results. Before saving the file, `create-shortcut` shows the command and checks that it parses.

- **Output:** ZIP, VHDX, E01, a directory or SFTP. ZIP, VHDX and E01 default to the `Kumade-Results` folder beside the program. Any other folder must be an absolute path such as `E:\Evidence` or `\\server\share\Evidence`, because an elevated program starts in `C:\Windows\System32` on the volume being collected. For SFTP, the shortcut stores the server, user, host-key fingerprint, port and upload directory, and Kumade asks for the password when the shortcut runs. S3 is not offered because it needs temporary AWS credentials in environment variables.
- **Run as administrator:** on by default, so Windows asks for elevation whenever the shortcut is opened. With No, right-click the shortcut and choose **Run as administrator**.
- **Program name:** the file name of the Kumade program beside the shortcut, such as `kumade.exe`. Use the build that matches the computers you collect from.

The shortcut finds the program in its own folder, so you can copy the folder to another drive or computer. When Windows finds the program there, it can update the shortcut with the program's location. RAM capture also needs DumpIt in `tools\DumpIt` beside the program. See [RAM acquisition](../memory-acquisition.md).

An existing file is replaced only after you confirm. The shortcut stores the command line, never a password.

## Full command help

Snapshot from `kumade 1.1.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show full help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.1.0

    Ask the collection questions and save a Windows shortcut that runs them

    Usage: kumade create-shortcut [OPTIONS]

    Options:
      -o, --output <FILE>  Save the shortcut to this .lnk file instead of asking where to save it
      -h, --help           Print help
    ```

[Download plain-text help](help/create-shortcut.txt).
