<h1 align="center">🦉 OScorer</h1>

<p align="center"><b>PowerShell Obfuscation Scorer</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OScorer/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OScorer is a risk-scoring tool for PowerShell obfuscation techniques. It analyses PowerShell script files or command strings, detects obfuscation indicators, and assigns a risk score. It can scan directories recursively and save JSON reports.

---

## ✨ Features

- Analyses .ps1 script files or inline PowerShell command strings
- Risk scoring for common PowerShell obfuscation techniques; what ordinary administration scripts use counts little
- Reads UTF-8, UTF-16 and Windows-1252 scripts (`.ps1`, `.psm1`, `.psd1`)
- Recursive batch scanning of a directory
- Configurable minimum score threshold for saving reports
- JSON report, self-contained HTML page and alert log in the current or a chosen directory
- Offline sandboxed self-test

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OScorer.git
cd OScorer
pip install .          # installs the `OScorer` command
# or run it without installing:
python3 -m oscorer
```

## 🚀 Usage

```bash
OScorer                                  # interactive menu
OScorer -f script.ps1
OScorer -c "IEX (New-Object Net.WebClient).DownloadString(...)"
OScorer --batch-dir ./scripts --min-score 70
OScorer -f script.ps1 --html report.html     # one self-contained page
OScorer --self-test
OScorer --version
OScorer --help

# without installing:
python3 -m oscorer --help
```

## 🗂️ Project layout

A Python package (`oscorer/`): `base64_helpers`, `batch`, `constants`, `deps`, `engine`, `entropy`, `entry_point`, `export`, `files`, `htmlkit`, `interactive`, `interrupt`, `menu`, `normalize`, `page`, `patterns`, `report`, `session`, `ui`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OScorer/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
