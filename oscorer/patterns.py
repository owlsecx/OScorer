

from __future__ import annotations
from .deps import List, Optional, Tuple, re
from .entropy import high_entropy_strings

# ═══════════════════════════════════════════════════════════════
#   SCORING PATTERNS
# ═══════════════════════════════════════════════════════════════

def _build_patterns() -> List[Tuple[int, re.Pattern, str, str]]:
    """Returns (points, compiled_pattern, description, category)."""
    return [
        # ── Execution ──────────────────────────────────────────
        (50, re.compile(r"(?i)\bI(?:nvoke)?-?E(?:xpression)?\b|\bIEX\b"),
         "Invoke-Expression / IEX  (dynamic execution)",          "Execution"),
        (20, re.compile(r"(?i)Start-Process|cmd\.exe|powershell(?:\.exe)?"
                        r"|wscript|cscript|mshta|rundll32|regsvr32"),
         "Suspicious process spawning",                            "Execution"),

        # ── Encoding ───────────────────────────────────────────
        (45, re.compile(r"(?i)-(?:enc|encodedcommand)\b"),
         "EncodedCommand parameter",                               "Encoding"),
        (30, re.compile(r"[A-Za-z0-9+/]{100,}={0,2}"),
         "Long Base64 string (≥100 chars)",                       "Encoding"),
        (25, re.compile(r"(?i)FromBase64String|ToBase64String"),
         "Base64 transformation functions",                        "Encoding"),
        (15, re.compile(r"(?i)\[System\.Text\.Encoding\]|GetString\s*\("),
         "Encoding/decoding via .NET System.Text",                 "Encoding"),

        # ── Obfuscation ────────────────────────────────────────
        (18, re.compile(r"(?i)\(\s*\[char\]\s*\d+\s*\)"),
         "Character casting  [char]NNN",                           "Obfuscation"),
        (12, re.compile(r"(?i)\$\{[a-zA-Z0-9_]{10,}\}"),
         "Obfuscated variable names  ${long_name}",                "Obfuscation"),
        (10, re.compile(r"(?i)(?:`[a-z]){4,}"),
         "Backtick escape obfuscation",                            "Obfuscation"),
        (10, re.compile(r"(?i)\b-r(?:eplace)?\b\s+['\"].{1,8}['\"]\s*,"
                        r"\s*['\"].{0,8}['\"]"),
         "String replace obfuscation",                             "Obfuscation"),
        (12, re.compile(r"(?i)\bformat\b|\-f\s"),
         "Format string obfuscation  (-f / format)",               "Obfuscation"),
        (10, re.compile(r"(?i)\bjoin\b|\bsplit\b"),
         "Join/Split string manipulation",                         "Obfuscation"),
        (15, re.compile(r"(?i)\[regex\]::|\bregex\b.*\breplace\b"),
         "Regex-based string substitution",                        "Obfuscation"),

        # ── Network ────────────────────────────────────────────
        (25, re.compile(r"(?i)DownloadFile|DownloadString|WebClient\b|HttpClient\b"
                        r"|Invoke-WebRequest\b|\biwr\b|\bcurl\b|\bwget\b"),
         "Download cradle pattern",                                "Network"),
        (18, re.compile(r"(?i)\b(?:New-Object)\b.*\b(?:Net\.WebClient|"
                        r"System\.Net\.WebClient)\b"),
         "WebClient object construction",                          "Network"),
        (15, re.compile(r"(?i)Net\.Sockets|TcpClient|UdpClient"
                        r"|System\.Net\.Sockets"),
         "Raw socket / network connection",                        "Network"),
        (12, re.compile(r"(?i)https?://[^\s\"']{5,}"),
         "Hardcoded URL",                                          "Network"),

        # ── Evasion ────────────────────────────────────────────
        (35, re.compile(r"(?i)AmsiUtils|AmsiScanBuffer|AmsiInitFailed"
                        r"|EtwEventWrite|VirtualProtect|GetProcAddress"),
         "AMSI/ETW bypass indicators",                             "Evasion"),
        (25, re.compile(r"(?i)Reflection\.Assembly|Assembly\.Load\b"
                        r"|\bLoad\s*\(|\bGetType\s*\("),
         "Reflection / in-memory assembly loading",                "Evasion"),
        (15, re.compile(r"(?i)\bSet-ExecutionPolicy\b|\bBypass\b"),
         "Execution policy bypass",                                "Evasion"),
        (15, re.compile(r"(?i)\bAdd-Type\b|\bDllImport\b"),
         "Native interop / Add-Type",                              "Evasion"),
        (10, re.compile(r"(?i)\bhidden\b|\bwindowstyle\b\s+hidden"),
         "Hidden window execution",                                "Evasion"),
        (18, re.compile(r"(?i)VirtualAlloc|VirtualAllocEx|WriteProcessMemory"
                        r"|CreateThread|NtUnmapViewOfSection"),
         "Process injection / shellcode primitives",               "Evasion"),
        (15, re.compile(r"(?i)Get-WmiObject|Get-CimInstance"
                        r"|ManagementObject|Win32_Process"),
         "WMI execution / lateral movement",                       "Evasion"),

        # ── Persistence ────────────────────────────────────────
        (12, re.compile(r"(?i)scheduled.task|schtasks|at\.exe"),
         "Scheduled task creation",                                "Persistence"),
        (12, re.compile(r"(?i)HKLM:|HKCU:|New-ItemProperty|Set-ItemProperty"),
         "Registry modification",                                  "Persistence"),
        (10, re.compile(r"(?i)\$env:APPDATA|\$env:TEMP|\$env:TMP"),
         "Temp/AppData directory usage",                           "Persistence"),
        (10, re.compile(r"(?i)New-Service|sc\.exe|Set-Service"),
         "Service installation",                                   "Persistence"),

        # ── Credential Access ──────────────────────────────────
        (20, re.compile(r"(?i)Mimikatz|sekurlsa|lsadump|logonpasswords"),
         "Credential dumping keywords (Mimikatz)",                 "CredAccess"),
        (15, re.compile(r"(?i)ConvertTo-SecureString|Get-Credential"
                        r"|[Ss]ecure[Ss]tring"),
         "Credential string handling",                             "CredAccess"),
        (12, re.compile(r"(?i)SAMKey|LsaOpenPolicy|NtlmHash|password\s*="),
         "Credential/password artifact patterns",                  "CredAccess"),
    ]


PATTERNS: List[Tuple[int, re.Pattern, str, str]] = _build_patterns()


def token_density_score(text: str) -> Tuple[int, Optional[str]]:
    """Score based on special-character density (obfuscation indicator)."""
    if not text:
        return 0, None
    specials = sum(1 for c in text if c in "{}[]()$`^&|;,+~@%")
    ratio = specials / max(len(text), 1)
    if ratio > 0.15:
        return 15, f"Very high special-character density ({ratio:.2%})"
    if ratio > 0.12:
        return 12, f"High special-character density ({ratio:.2%})"
    if ratio > 0.08:
        return 8,  f"Moderate special-character density ({ratio:.2%})"
    return 0, None


def entropy_score(content: str) -> Tuple[int, Optional[str]]:
    """Add score if long high-entropy strings are present."""
    samples = high_entropy_strings(content)
    if samples:
        return 15, f"High-entropy string detected (possible encoded payload)"
    return 0, None
