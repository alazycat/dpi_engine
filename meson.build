# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# Meson build configuration for DPI Engine

project('dpi_engine', 'c',
  version: '1.0.0',
  meson_version: '>= 0.55.0',
  default_options: [
    'warning_level=2',
    'c_std=c11',
    'buildtype=release',
  ]
)

# Project paths
inc_dir = include_directories('src/include', 'src')

# Compiler flags
cc = meson.get_compiler('c')
cflags = [
  '-Wall',
  '-Wextra',
  '-Wno-unused-parameter',
  '-D_DEFAULT_SOURCE',
  '-D_GNU_SOURCE',
]

# Add DPDK and nDPI include paths
dpdk_dep = dependency('libdpdk', required: true, method: 'pkg-config')
ndpi_dep = dependency('libndpi', required: true, method: 'pkg-config')

# pthread dependency
pthread_dep = dependency('threads')

# Common source files
common_sources = files(
  'src/common/config.c',
  'src/common/log.c',
  'src/common/utils.c',
  'src/common/hash.c',
)

common_deps = [pthread_dep]

# DPDK module sources
dpdk_sources = files(
  'src/dpdk/dpdk_port.c',
  'src/dpdk/dpdk_mbuf.c',
  'src/dpdk/dpdk_hash.c',
)

dpdk_deps = [dpdk_dep]

# DPI module sources
dpi_sources = files(
  'src/dpi/dpi_engine.c',
  'src/dpi/dpi_flow.c',
  'src/dpi/dpi_flow_shard.c',
  'src/dpi/file_detector.c',
  'src/dpi/file_magic.c',
  'src/dpi/http_file_handler.c',
  'src/dpi/protocols/proto_parser.c',
  'src/dpi/protocols/proto_mysql.c',
  'src/dpi/protocols/proto_redis.c',
  'src/dpi/protocols/proto_modbus.c',
  'src/dpi/protocols/proto_mqtt.c',
  'src/dpi/protocols/proto_postgres.c',
)

dpi_deps = [ndpi_dep]

# IPC module sources
ipc_sources = files(
  'src/ipc/ipc_msg.c',
  'src/ipc/ipc_ring.c',
)

# Metadata module sources
metadata_sources = files(
  'src/metadata/metadata_handler.c',
  'src/metadata/proto_http.c',
  'src/metadata/meta_http.c',
  'src/metadata/meta_tls.c',
  'src/metadata/meta_dns.c',
  'src/metadata/meta_smtp.c',
  'src/metadata/meta_ftp.c',
  'src/metadata/meta_ssh.c',
  'src/metadata/meta_mysql.c',
  'src/metadata/meta_postgres.c',
  'src/metadata/meta_redis.c',
)

# File restore module sources
file_restore_sources = files(
  'src/file_restore/fr_main.c',
  'src/file_restore/fr_stream.c',
  'src/file_restore/fr_file.c',
)

# Create static library with all common code
dpi_engine_lib = static_library('dpi_engine',
  common_sources + dpdk_sources + dpi_sources + ipc_sources + metadata_sources + file_restore_sources,
  include_directories: inc_dir,
  dependencies: common_deps + dpdk_deps + dpi_deps,
  c_args: cflags,
)

dpi_engine_dep = declare_dependency(
  link_with: dpi_engine_lib,
  include_directories: inc_dir,
  dependencies: common_deps + dpdk_deps + dpi_deps,
)

# DPI main executable
dpi_main_sources = files('src/main/dpi_main.c')

executable('dpi_main',
  dpi_main_sources,
  include_directories: inc_dir,
  dependencies: dpi_engine_dep,
  c_args: cflags,
  install: true,
)

# File restore executable
fr_main_sources = files('src/main/file_restore_main.c')

executable('file_restore_main',
  fr_main_sources,
  include_directories: inc_dir,
  dependencies: dpi_engine_dep,
  c_args: cflags,
  install: true,
)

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

# Summary
summary({
  'Version': meson.project_version(),
  'DPDK': dpdk_dep.found(),
  'nDPI': ndpi_dep.found(),
  'Tests': get_option('enable_tests'),
  'Debug': get_option('enable_debug'),
}, section: 'Configuration')