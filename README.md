# 🦉 OScorer

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-OForensics-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0-cyan?style=flat-square"/>
</p>

> **OScorer** — PowerShell Obfuscation Scorer

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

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
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OScorer -f script.ps1
./OScorer -c "IEX (New-Object Net.WebClient).DownloadString('...')"
./OScorer --batch-dir ./scripts --min-score 70
./OScorer --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OScorer --help   # watch every network call
firejail --net=none ./OScorer --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

## See also

[PowerShell Pro Obfuscator](https://www.pelock.com/products/powershell-pro-obfuscator) — protect PowerShell you distribute to customers (obfuscation scoring research).

