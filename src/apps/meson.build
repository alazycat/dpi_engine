# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors

# Process entrypoints
# dpi_main:          primary process (RX, DPI, metadata, file detection)
# file_restore_main: secondary process (file reassembly via IPC rings)
# file_scan_main:    standalone scanner of restored files (no DPDK)
# ids_rulecheck:     ruleset coverage report (no DPDK, no EAL)

executable('dpi_main',
  'dpi_main.c',
  include_directories: inc_dir,
  dependencies: dpi_engine_dep,
  c_args: cflags,
  install: true,
)

executable('file_restore_main',
  'file_restore_main.c',
  include_directories: inc_dir,
  dependencies: dpi_engine_dep,
  c_args: cflags,
  install: true,
)

executable('pcap_replay',
  'pcap_replay.c',
  include_directories: inc_dir,
  dependencies: dpi_engine_dep,
  c_args: cflags,
  install: true,
)

executable('file_scan_main',
  'file_scan_main.c',
  include_directories: inc_dir,
  dependencies: dpi_engine_dep,
  c_args: cflags,
  install: true,
)

# Ruleset coverage report: loads a Snort/Suricata rule file exactly like the
# runtime and prints how much of it is enforceable (no EAL, no NIC).
executable('ids_rulecheck',
  'ids_rulecheck.c',
  include_directories: inc_dir,
  dependencies: dpi_engine_dep,
  c_args: cflags,
  install: true,
)
