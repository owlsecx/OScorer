

from __future__ import annotations

# ═══════════════════════════════════════════════════════════════
#   CONSTANTS
# ═══════════════════════════════════════════════════════════════

APP_NAME     = "OScorer"
VERSION      = "2.0.0"
DEVELOPER    = "khaled.s.haddad"
WEBSITE      = "owlsec.org"

REPORT_FILE  = "oscorer_report.json"
ALERT_LOG    = "oscorer_highrisk.log"
BATCH_REPORT = "oscorer_batch_report.json"

MAX_CONTENT_SIZE = 10 * 1024 * 1024   # 10 MB hard limit per file
MAX_BATCH_FILES  = 5_000              # safety cap for batch mode
