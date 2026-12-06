# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# Module aggregation. Each module directory defines a <name>_sources list;
# this file wires them into the engine library and declares the dependency.

# Per-layer dependencies (order: foundational first)
common_deps = [pthread_dep, zlib_dep]
dpdk_deps = [dpdk_dep]
dpi_deps = [ndpi_dep, yara_dep]
# Scan stack only (L2 unpacking); kept separate so the DPDK entrypoints do
# not have to link an archive library they never call
scan_deps = [archive_dep, curl_dep]
# Rules layer: PCRE2 when available (optional dependency)
rules_deps = pcre2_dep.found() ? [pcre2_dep] : []

# Module source lists
subdir('common')
subdir('dpdk')
subdir('ipc')
subdir('parser')
subdir('dpi')
subdir('metadata')
subdir('audit')
subdir('pcap')
subdir('filexfer')
subdir('file_restore')
subdir('scan')
subdir('rules')
subdir('ips')

# Engine static library (data plane + control plane, no process entrypoints)
dpi_engine_lib = static_library('dpi_engine',
  common_sources + dpdk_sources + ipc_sources + parser_sources +
  dpi_sources + metadata_sources + audit_sources + filexfer_sources +
  file_restore_sources +
  pcap_sources +
  scan_sources +
  rules_sources +
  ips_sources,
  include_directories: inc_dir,
  dependencies: common_deps + dpdk_deps + dpi_deps + scan_deps +
                rules_deps,
  c_args: cflags,
)

dpi_engine_dep = declare_dependency(
  link_with: dpi_engine_lib,
  include_directories: inc_dir,
  dependencies: common_deps + dpdk_deps + dpi_deps + scan_deps,
)

# Process entrypoints (link against the engine library)
subdir('apps')
