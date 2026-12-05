# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors

# Post-restore file scan pipeline: consumes restore JSONL completion events,
# runs detection stages, emits result JSONL. Depends on common (+file_magic
# in later stages); never on dpdk/ipc/dpi.
scan_sources = files(
  'scan_tail.c',
  'scan_queue.c',
  'scan_repute.c',
  'scan_l0.c',
  'scan_output.c',
  'scan_stage.c',
  'scan_yara.c',
  'scan_unpack.c',
  'scan_ids.c',
  'scan_dlp.c',
  'scan_ac.c',
  'scan_sandbox.c',
)
