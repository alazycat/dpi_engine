# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# Integration scripts (enable with -Denable_integration_tests=true).
#
# Each script builds its own fixtures under /tmp and takes the build
# directory as its first argument. None of them needs a NIC; the replay
# test needs DPDK EAL but runs headless (--no-huge).

integration_env = environment()
integration_env.set('DPI_BUILD_DIR', meson.global_build_root())

test('integration_file_scan',
  find_program('test_file_scan.sh'),
  args: [meson.global_build_root()],
  env: integration_env,
  timeout: 120,
  is_parallel: false,
)

test('integration_file_scan_sandbox',
  find_program('test_file_scan_sandbox.sh'),
  args: [meson.global_build_root()],
  env: integration_env,
  timeout: 120,
  is_parallel: false,
)

# Needs root and two ports; exits 77 (skip) everywhere else, which is how the
# requirement stays visible instead of failing a developer build.
test('integration_ids_ips_inline',
  find_program('test_ids_ips_inline.sh'),
  args: [meson.global_build_root()],
  env: integration_env,
  timeout: 300,
  is_parallel: false,
)

test('integration_ids_ips_dryrun',
  find_program('test_ids_ips_dryrun.sh'),
  args: [meson.global_build_root()],
  env: integration_env,
  timeout: 120,
  is_parallel: false,
)

test('integration_ids_reload',
  find_program('test_ids_reload.sh'),
  args: [meson.global_build_root()],
  env: integration_env,
  timeout: 180,
  is_parallel: false,
)

test('integration_ids_rule_load',
  find_program('test_ids_rule_load.sh'),
  args: [meson.global_build_root()],
  env: integration_env,
  timeout: 180,
  is_parallel: false,
)

test('integration_ids_coverage',
  find_program('test_ids_coverage.sh'),
  args: [meson.global_build_root()],
  timeout: 60,
  is_parallel: false,
)

test('integration_ids_rules',
  find_program('test_ids_rules.sh'),
  args: [meson.global_build_root()],
  env: integration_env,
  timeout: 180,
  is_parallel: false,
)

test('integration_output_syslog',
  find_program('test_output_syslog.sh'),
  args: [meson.global_build_root()],
  env: integration_env,
  timeout: 120,
  is_parallel: false,
)

test('integration_pcap_replay',
  find_program('test_pcap_replay.sh'),
  args: [meson.global_build_root()],
  env: integration_env,
  timeout: 180,
  is_parallel: false,
)
