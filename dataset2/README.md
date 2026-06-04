# codex_dataset_2

Generated from `codex_dataset` after applying `CODEX_DATASET_DEEP_AUDIT_0602.md`.

Changes:
- Corrected audit-confirmed labels, plus the audit's stronger direction for tc34, tc84, and tc88.
- Repaired pre-final impossible setup in tc41-tc56: non-existent ACE `00 00 00 08 00 03 E1 01` -> real Range1 write-lock ACE `00 00 00 08 00 03 E8 01`, and setup ActiveKey `[0]` -> UID-shaped NULL `0000000000000000`.
- Repaired tc66/tc67/tc70 so successful setup sessions use enabled User1 instead of disabled User2.

Labels are not forced to 60/60; they follow the audit's per-case verdicts.
