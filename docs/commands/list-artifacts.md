# `list-artifacts`

List supported DFIR artifacts.

Inspect the embedded catalogue before narrowing a collection. This lists
acquisition definitions, not every matching file on the computer.

Look for a selector such as `ServerRoles.IIS`, its acquisition stage and any source OS requirement. See [collection policy](../collection/policy.md).

```powershell
.\kumade.exe list-artifacts --builtin
.\kumade.exe list-artifacts --catalog .\custom-catalogue.yaml
```

Use an explicit `--catalog` to select custom definitions. Kumade does not
silently load a catalogue found beside the executable. See the
[generated catalogue reference](../collection/catalogue.md).

Each topic lists the available choices, how to enable them and their IDs. **On by default** marks the normal selection. The tags describe how to handle the data. `Default` means no special handling tag applies. `Sensitive` warns of possible private data, `Large` of potentially high volume, and `PotentiallyMalicious` of untrusted content. An opt-in definition can have the `Default` tag.

For built-in IDs, renaming `Category` in a custom catalogue keeps the original opt-in requirement. New custom IDs are generally enabled by default. Giving them the name of a restricted category alone cannot protect them. Review the paths with `collect-test` before acquiring evidence.

In a custom definition, `ExcludePatterns` filters volume-relative paths for just that definition. For example, `Windows/System32/config/*.evt` excludes old event logs from the registry selection. For a named stream, match the path of its containing file. Other definitions can still select the file.

## Full command help

Snapshot from `kumade 1.2.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show full help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.2.0

    List supported DFIR artifacts

    Usage: kumade list-artifacts [OPTIONS]

    Options:
          --builtin            Show the embedded acquisition catalog
      -C, --catalog <CATALOG>  Load an acquisition catalog from this file
      -h, --help               Print help
    ```

[Download plain-text help](help/list-artifacts.txt).
