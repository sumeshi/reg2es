# reg2es

[![MIT License](http://img.shields.io/badge/license-MIT-blue.svg?style=flat)](LICENSE)
[![PyPI Version](https://img.shields.io/pypi/v/reg2es)](https://pypi.org/project/reg2es/)

![reg2es logo](https://gist.githubusercontent.com/sumeshi/c2f430d352ae763273faadf9616a29e5/raw/bd51b2539d8bb639d4f630ef13639706bed1f905/reg2es.svg)

A command-line tool and Python library for extracting forensic artifacts from
Windows NT Registry (REGF) hives and importing them into Elasticsearch.

Includes Registry artifact plugins based on
[regrippy](https://github.com/airbus-cert/regrippy) and inspired by
[RegRipper](https://github.com/keydet89/RegRipper3.0).


## Usage

**reg2es** can be used as a standalone command-line tool or integrated directly into your Python scripts.

```bash
reg2es SYSTEM SOFTWARE SAM
reg2json NTUSER.DAT -o artifacts.json
```

```python
from reg2es import reg2es

reg2es(["SYSTEM", "SOFTWARE", "SAM"])
```


### Arguments

Multiple inputs passed in one invocation form one registry dataset. This lets
plugins such as `localgroups` enrich SAM results using SOFTWARE data, regardless
of the order of input paths.

```bash
reg2es SAM SOFTWARE
```

reg2es can recursively process all registry files under a specified directory:

```bash
tree .
regfiles/
  ├── NTUSER.DAT
  ├── NTUSER.MAN
  ├── SAM
  └── subdirectory/
    ├── SOFTWARE
    └── subsubdirectory/
      ├── SYSTEM
      └── UsrClass.dat

reg2es /regfiles/ # Recursively collects hives as one dataset.
```

Directory scans process REGF hive files only. Registry transaction logs and
unrelated files are not treated as standalone hives.

`reg2json` protects the hive and its adjacent `.LOG`, `.LOG1` and `.LOG2`
files from being overwritten, including when the input is a symbolic link.
This protection applies to both combined and split exports.

Registry lookups ignore letter case and preserve original spelling in
the evidence. If a task action is truncated, the task remains available
with its raw `Actions_raw` data and an extraction diagnostic.


### Parallel environment exports

`reg2json` can read independent SYSTEM hives in parallel when you select
`--plugin env` alone. For example, to export environment variables from a
directory of collected SYSTEM hives with up to four worker processes, run

```bash
reg2json collected/ --plugin env --workers 4 --format jsonl -o environment.jsonl
```

Use `--no-multiprocess` or `-j 1` to force serial processing for any plugin.
Use `-m` or `--multiprocess` to request workers for smaller `env` exports.
Do not combine `--no-multiprocess` with `-m` or a worker count above one.

By default, the CLI uses up to four workers for at least 500 hives named
`SYSTEM` (case-insensitive) of at most 1 MiB each. These thresholds are
performance heuristics. Smaller jobs and larger hives stay serial by default.
Results follow the same sorted path order as a serial export. If another hive
type produces results or a worker batch exceeds 1,024 records, the CLI discards
the staged files and retries the full dataset serially before publishing.

Other plugin selections, the Python API and Elasticsearch imports stay serial.
Plugins such as `localgroups` and `gpo` depend on processing multiple hives
in a specific order.


### Common options

- `--plugin NAME`: run one plugin; repeat to select several. By default,
  compatible, default-enabled plugins run. The exhaustive `regtime` plugin is
  opt-in.
- `--list-plugins`: print the 41 bundled plugins and exit.
- `--size N`: set the generation and indexing chunk size (default: 500).
- `--tags tag1,tag2`: add custom tags to every document.
- `--quiet`: suppress progress output.

`reg2es` also accepts Elasticsearch connection options including
`--host`, `--port`, `--index`, `--scheme`, `--pipeline`, `--login`, `--pwd`,
`--ca-certs`, and `--no-verify-certs`. Run `reg2es --help` or
`reg2json --help` for all options.

TLS verification is enabled by default. For a private CA, use
`--ca-certs /path/to/ca.pem` on the command line or
`ca_certs="/path/to/ca.pem"` in Python.

If a Bulk response rejects individual documents with status 429, only those
documents are retried, after 1, 2 and 4 seconds. A permanent error or exhausted
retries stop the import before the next chunk is sent, even within one input
batch. Documents already indexed remain in Elasticsearch.


### Examples

When using from the command line:

```bash
reg2es SYSTEM --plugin services --host localhost --index registry-artifacts
```

When using from a Python script:

```py
reg2es(
    ["SYSTEM", "SOFTWARE"],
    host="localhost",
    index="registry-artifacts",
    plugin_names=["services", "systeminfo"],
    additional_tags=["host-01", "case-42"],
)
```

With Elasticsearch authentication:

```bash
reg2es SYSTEM --login elastic --pwd '******'
```

reg2es sends documents through the Bulk API and does not inspect or manage
indices or mappings. Define mappings before importing as needed.
`reg2es.value_data` preserves the original value and may contain mixed types.
To retain it in `_source` without indexing it, predefine the field as
`{"type": "object", "enabled": false}`. Mapping conflicts are reported as Bulk
errors and stop the import.


## Appendix

### reg2json

**reg2es** also includes `reg2json`, a command-line tool for converting Windows NT Registry into JSON files. :sushi: :sushi: :sushi:

```bash
reg2json NTUSER.DAT --plugin userassist -o artifacts.json
```

Use `--format jsonl` (or `ndjson`) to write one record per line.
The default output extension is `.jsonl`:

```bash
reg2json NTUSER.DAT --plugin userassist --format jsonl -o artifacts.jsonl
```

Use `--split` to write one file per plugin. With `--split`, `-o` names the
output directory:

```bash
reg2json collected-hives/ --split -o artifacts/
```

Input and extraction errors are reported to stderr while remaining inputs are
processed. Partial extraction exits 1, even with `--quiet`; output and
Elasticsearch errors stop processing.

The exhaustive `regtime` timeline is excluded from the default plugin set
because it emits one record for every registry key. Run it explicitly when
needed:

```bash
reg2json collected-hives/ --plugin regtime -o regtime.json
```

You can also convert registry files directly into a Python `list[dict]`:

```python
from reg2es import reg2json

result: list[dict] = reg2json(
    ["SOFTWARE", "SAM"],
    plugin_names=["localgroups"],
    additional_tags=["host-01"],
)
```

Python APIs raise `PartialExtractionError` on recovered partial results;
JSON APIs expose completed records in the exception's `records` attribute.


The `tasks` plugin matches TaskCache value names, category keys and GUIDs
case-insensitively. When available, it uses the last start time from
`DynamicInfo`, then the creation time, before falling back to key LastWrite.

## Output Format Example

```json
{
  "@timestamp": "2015-10-30T07:24:57.814133Z",
  "event": {
    "provider": "registry",
    "module": "windows",
    "dataset": "windows.registry",
    "kind": "event",
    "category": ["registry"],
    "type": ["info"],
    "action": "compname"
  },
  "registry": {
    "hive": "HKLM",
    "key": "SYSTEM\\ControlSet001\\Control\\ComputerName\\ComputerName",
    "path": "HKLM\\SYSTEM\\ControlSet001\\Control\\ComputerName\\ComputerName\\ComputerName",
    "value": "ComputerName",
    "data": {
      "type": "REG_SZ",
      "strings": ["DESKTOP-EXAMPLE"]
    }
  },
  "log": {
    "file": {"path": "/evidence/SYSTEM"}
  },
  "tags": ["registry", "host-01"],
  "reg2es": {
    "plugin": {"name": "compname"},
    "source": {
      "hive": "SYSTEM",
      "key_path": "ROOT\\ControlSet001\\Control\\ComputerName\\ComputerName"
    },
    "value_data": "DESKTOP-EXAMPLE",
    "value_type": "RegSZ"
  }
}
```


## Installation

### From PyPI

```bash
$ pip install reg2es
```

### With uv

```bash
$ uv add reg2es
```

### From GitHub Releases

Standalone binaries are available from GitHub Releases for systems without a Python environment.

```bash
$ chmod +x ./reg2es
$ ./reg2es {{options...}}
```

```powershell
> reg2es.exe {{options...}}
```


## Contributing

The source code for **reg2es** is hosted on GitHub: https://github.com/sumeshi/reg2es.
Please report issues and feature requests. :sushi: :sushi: :sushi:


## License

Standalone release ZIPs include `LICENSES.txt` with the project, bundled plugin,
runtime dependency and build Python license notices. Keep it with the executables
when redistributing them.

**reg2es** is released under the [MIT](LICENSE) License.

### Third-Party Notices

This product includes code derived from
[regrippy v2.0.3](https://github.com/airbus-cert/regrippy) by Airbus CERT,
licensed under Apache License 2.0. The included ShimCache parser carries
the original copyright notice of Andrew Davis, Mandiant (2012). See the
[Apache 2.0 license text](LICENSES/Apache-2.0.txt) and the source-file notices.
