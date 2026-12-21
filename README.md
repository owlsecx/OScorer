<h1 align="center">🦉 OScorer</h1>

<p align="center"><b>PowerShell Obfuscation Scorer</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OScorer is a risk-scoring tool for PowerShell obfuscation techniques. It analyses PowerShell script files or command strings, detects obfuscation indicators, and assigns a risk score. It can scan directories recursively and save JSON reports.

---

## ✨ Features

- Analyses .ps1 script files or inline PowerShell command strings
- Risk scoring for common PowerShell obfuscation techniques
- Recursive batch scanning of a directory
- Configurable minimum score threshold for saving reports
- JSON report and alert-log output to a chosen directory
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
OScorer --self-test
OScorer --help

# without installing:
python3 -m oscorer --help
```

## 🗂️ Project layout

A Python package (`oscorer/`): `base64_helpers`, `batch`, `constants`, `deps`, `engine`, `entropy`, `entry_point`, `export`, `files`, `interactive`, `menu`, `normalize`, `patterns`, `report`, `session`, `ui`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
