# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# Meson build configuration for DPI Engine

project('dpi_engine', 'c',
  version: '1.0.0',
  meson_version: '>= 0.58.0',
  default_options: [
    'warning_level=2',
    'c_std=c11',
    'buildtype=release',
  ]
)

# Public headers: <root>/include (bare "dpi_*.h" includes)
# Module sources:  <root>/src/<module> ("module/file.h" includes)
inc_dir = include_directories('include', 'src')

# Compiler flags
cc = meson.get_compiler('c')
cflags = [
  '-Wall',
  '-Wextra',
  '-Wno-unused-parameter',
  '-D_DEFAULT_SOURCE',
  '-D_GNU_SOURCE',
]

# Warnings are errors by default: the tree builds clean with the reference
# toolchain (gcc 13), and a gate that is only checked by eye is not a gate.
# Use -Dwerror=false on a toolchain that introduces new warnings it cannot
# silence yet, but then fix them -- do not leave it off.
if get_option('enable_werror')
  cflags += ['-Werror']
endif

# Add DPDK and nDPI include paths
dpdk_dep = dependency('libdpdk', required: true, method: 'pkg-config')
ndpi_dep = dependency('libndpi', required: true, method: 'pkg-config')

# YARA rules engine (L1 detection stage, scan/scan_yara.c)
yara_dep = dependency('yara', required: true, method: 'pkg-config')

# zlib (JSONL rotation compression, common/file_compress.c)
zlib_dep = dependency('zlib', required: true, method: 'pkg-config')

# libcurl (L4 external sandbox stage, scan/scan_sandbox.c)
curl_dep = dependency('libcurl', required: true, method: 'pkg-config')

# libarchive (L2 recursive unpacking stage, scan/scan_unpack.c)
archive_dep = dependency('libarchive', version: '>=3.6', required: true,
                         method: 'pkg-config')

# pthread dependency
pthread_dep = dependency('threads')

# Module sources, engine library and process entrypoints
subdir('src')

# Install configuration files
install_data(
  'config/dpi_engine.conf',
  install_dir: get_option('sysconfdir') / 'dpi_engine',
)

# Install scripts
install_data(
  'scripts/setup_hugepages.sh',
  'scripts/start.sh',
  install_dir: get_option('bindir'),
)

# Tests
if get_option('enable_tests')
  subdir('tests')
endif

# Fuzz targets (standalone mutation driver; see docs/FUZZING.md)
if get_option('enable_fuzz')
  subdir('tests/fuzz')
endif

# Summary
summary({
  'Version': meson.project_version(),
  'DPDK': dpdk_dep.found(),
  'nDPI': ndpi_dep.found(),
  'YARA': yara_dep.found(),
  'libarchive': archive_dep.found(),
  'libcurl': curl_dep.found(),
  'zlib': zlib_dep.found(),
  'Tests': get_option('enable_tests'),
  'Debug': get_option('enable_debug'),
}, section: 'Configuration')
