# tools/

Third-party binaries and data used by IAI. Nothing here is imported as Python. Every tool is executed as a subprocess or read as data.

## Collector parsers (used by `collectors/collector.py`, shipped in the Field Kit)

`AmcacheParser.exe`, `AppCompatCacheParser.exe`, `EvtxECmd.exe`, `JLECmd.exe`, `LECmd.exe`, `MFTECmd.exe`, `PECmd.exe`, `RBCmd.exe` (Eric Zimmerman's tools), `autorunsc.exe` (Sysinternals), `rip.exe` (RegRipper).

## File / Malware Analysis tools (analyst workstation only, excluded from the Field Kit)

| File | Version | Source | SHA-256 | Licence | Used by |
|---|---|---|---|---|---|
| `capa.exe` | v10.0.0 | https://github.com/mandiant/capa/releases/download/v10.0.0/capa-v10.0.0-windows.zip | `edda89c65a445ce45b35959459932880d78b9f886065336eb3d1e38152b6c01f` | Apache-2.0 | `CAPA_Capability_Mapper` (rules + signatures are embedded in the standalone build) |
| `floss.exe` | v3.2.0 | https://github.com/mandiant/flare-floss/releases/download/v3.2.0/floss-v3.2.0-windows.zip | `944d876e3ce4b4190a58cce6a0c96a5cdc47db40b75d86d717ffe612bde88ca3` | Apache-2.0 | `Ghidra_Reverse_Engineering_Agent` (stack/tight/decoded strings) |
| `yara_rules/yara-forge-core.yar` | YARA Forge 20261213, "core" package (5,089 rules) | https://github.com/YARAHQ/yara-forge/releases/download/20261213/yara-forge-rules-core.zip | (rule text) | per-rule, see each rule's `license` meta | `YARA_Signature_Scanner` (default rules folder when `YARA_RULES_DIR` is unset) |

The Mandiant release binaries are **not Authenticode-signed**. Verify the SHA-256 above against the release page before trusting a copy.

**Overrides:** `CAPA_PATH`, `CAPA_RULES`, `CAPA_SIGNATURES`, `CAPA_TIMEOUT`; `FLOSS_PATH`, `FLOSS_TIMEOUT`; `YARA_RULES_DIR`.

**Updating:**
- capa/FLOSS: replace the `.exe` with a newer release build and update this table.
- YARA rules: drop more `.yar` files into `yara_rules/`; every file in the folder is compiled. A file that fails to compile is skipped and reported, and does not break the rest.
