# Network Configuration Audit Scripts

`n!rjh@rgotdatdope`

Standalone offline configuration security auditors for network switches, routers, and firewalls, producing console summaries and `Config Review Status` reports.

## Contents

| File | Purpose |
|---|---|
| [netaudit.py](netaudit.py) | Multi-vendor network configuration auditor for CLI text (`.cfg`, `.conf`, `.txt`, `.config`, `.cfgx`, `.log`, `.bak`, `.backup`) and XML exports (Palo Alto PAN-OS / Panorama, NETCONF/YANG, generic XML). Evaluates 16 core benchmarks plus optional `--extended` platform checks. |
| [fortiaudit.py](fortiaudit.py) | FortiGate / FortiOS structural configuration auditor evaluating 45 controls across Management Plane, Administration & AAA, Logging, Firewall Policy, VPN & Cryptography, and System & Resilience. |
| [fw_benchmark_audit.py](fw_benchmark_audit.py) | FortiGate configuration reviewer against a fixed 16-control benchmark (`PASS` / `FAIL` / `AMBIGUOUS`), exporting a two-sheet Excel workbook (`Summary` and `Detailed Findings`) with line-numbered excerpts. |
| [requirements.txt](requirements.txt) | Optional report export dependencies (`openpyxl`, `python-docx`). |

## Requirements

Console, JSON, and CSV output use only the Python 3 standard library. Optional Excel (`.xlsx`) and Word (`.docx`) report generation requires:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

- `openpyxl>=3.1.0` — XLSX export (`netaudit.py`, `fortiaudit.py`, `fw_benchmark_audit.py`)
- `python-docx>=1.1.0` — DOCX export (`netaudit.py`, `fortiaudit.py`)

## Usage

### `netaudit.py` — Multi-vendor CLI & XML auditor

Audits CLI configurations (Cisco IOS / IOS-XE, NX-OS, Arista EOS, Aruba AOS-CX / ArubaOS, HP ProCurve, Juniper JunOS, and generic CLI) and XML exports (Palo Alto PAN-OS / Panorama, NETCONF/YANG, and generic XML).

```sh
python3 netaudit.py                                      # audit ./Config (writes XLSX to .)
python3 netaudit.py -d /path/to/configs -r               # recurse a directory
python3 netaudit.py -f fw.xml "sw01 .cfg"                # explicit files
python3 netaudit.py -d Config -o Reports --formats xlsx docx json csv
python3 netaudit.py -d Config --extended --detail        # include platform checks & console details
python3 netaudit.py -d Config --overrides overrides.csv  # apply analyst overrides
```

Key flags:
- `-d / --config-dir`: input directory (defaults to `./Config` when `-f` is not given)
- `-f / --files`: explicit config paths
- `-r / --recursive`: recurse subdirectories
- `-o / --out-dir`, `-n / --name`: output directory (default `.`) and base filename (default `Config_Review_Status`)
- `--formats`: one or more of `xlsx`, `docx`, `json`, `csv` (default `xlsx`)
- `--start-row`: first worksheet row for XLSX matrix layout (default `7`)
- `--extended`: run deeper CLI / PAN-OS / XML checks and add an `Extended Controls` sheet
- `--overrides`: CSV (`file,benchmark,status[,confidence][,details]`) for manual analyst overrides
- `--no-timestamp`, `--detail`, `--quiet`

### `fortiaudit.py` — FortiOS 45-control auditor

Parses a FortiOS CLI backup (`config ... end` / `edit ... next`) into a structural tree, accounts for FortiOS factory defaults, and grades 45 controls with five states (`PASS`, `FAIL`, `WARN`, `MANUAL`, `N/A`) and confidence levels (`HIGH`, `MEDIUM`, `LOW`).

```sh
python3 fortiaudit.py -f Firewall_Conf.txt                     # console summary
python3 fortiaudit.py -f fw.txt --detail                       # evidence + remediation
python3 fortiaudit.py -f fw.txt --detail --category "VPN"      # filter by category
python3 fortiaudit.py -f fw.txt --detail --all                 # include passing controls
python3 fortiaudit.py -d Configs -r --formats xlsx docx json   # audit a directory
python3 fortiaudit.py -f a.conf b.conf --matrix                # cross-device benchmark matrix
python3 fortiaudit.py -d Configs --fail-on HIGH                # CI gate
```

Key flags:
- `-f / --files`: explicit config paths
- `-d / --config-dir`: directory of configs (defaults to `./Configs` when `-f` is not given)
- `-r / --recursive`: recurse subdirectories
- `-o / --out-dir`, `-n / --name`: output directory (default `.`) and base filename (default `Firewall_Config_Review`)
- `--formats`: any of `xlsx`, `docx`, `json`, `csv` (default: console only)
- `--detail`, `--all`, `--category`: evidence output controls
- `--matrix`: print the cross-device benchmark matrix (automatic with 2+ devices)
- `--fail-on`: exit `1` if any `FAIL` meets or exceeds `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`
- `--no-timestamp`, `--no-color`, `--quiet`

### `fw_benchmark_audit.py` — FortiOS 16-benchmark Excel auditor

Grades a FortiGate configuration backup against 16 fixed benchmarks (`PASS`, `FAIL`, `AMBIGUOUS`) and writes a two-sheet Excel workbook (`Summary` and `Detailed Findings`) with line-numbered excerpts.

```sh
python3 fw_benchmark_audit.py Firewall_Conf.txt
python3 fw_benchmark_audit.py Firewall_Conf.txt -o Review.xlsx
```

Flags:
- `config`: FortiOS configuration backup (`.conf` / `.txt`)
- `-o / --out`: output `.xlsx` path (default `<hostname>_Config_Review.xlsx`)
- `-q / --quiet`: suppress console output
