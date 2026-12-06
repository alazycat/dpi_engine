# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# Test configuration

# cmocka dependency for unit testing
cmocka_dep = dependency('cmocka', required: true)

# Unit test sources that don't use DPDK (can use UNIT_TESTING)
simple_test_sources = [
  'unit/test_utils.c',
  'unit/test_hash.c',
  'unit/test_log.c',
  'unit/test_config.c',
  'unit/test_fr_file.c',
  'unit/test_fr_main.c',
  'unit/test_fr_output.c',
  'unit/test_audit_output.c',
  'unit/test_file_compress.c',
  'unit/test_output_sink.c',
  'unit/test_pcap_reader.c',
  'unit/test_scan_tail.c',
  'unit/test_scan_queue.c',
  'unit/test_scan_stage.c',
  'unit/test_scan_yara.c',
  'unit/test_scan_repute.c',
  'unit/test_scan_l0.c',
  'unit/test_scan_output.c',
  'unit/test_scan_unpack.c',
  'unit/test_scan_dlp.c',
  'unit/test_scan_ids.c',
  'unit/test_scan_ac.c',
  'unit/test_scan_sandbox.c',
  'unit/test_ipv6_parse.c',
  'unit/test_ipv6_hash.c',
  'unit/test_metadata_output.c',
  'unit/test_metadata_alloc.c',
  'unit/test_parser.c',
  'unit/test_ftp_parser.c',
  'unit/test_tls_cert.c',
  'unit/test_ids_rule.c',
  'unit/test_ids_vars.c',
  'unit/test_ids_stream.c',
  'unit/test_ids_http.c',
  'unit/test_ids_dns.c',
  'unit/test_ids_tls.c',
  'unit/test_ids_engine.c',
  'unit/test_ips_policy.c',
]

# Unit test sources that use DPDK (avoid UNIT_TESTING macro conflict)
dpdk_test_sources = [
  'unit/test_dpi_engine.c',
  'unit/test_dpi_flow.c',
  'unit/test_dpdk_mbuf.c',
  'unit/test_dpdk_reasm.c',
  'unit/test_dpdk_port.c',
  'unit/test_meta_http.c',
  'unit/test_meta_tls.c',
  'unit/test_meta_dns.c',
  'unit/test_meta_smtp.c',
  'unit/test_meta_ftp.c',
  'unit/test_meta_ssh.c',
  'unit/test_meta_mysql.c',
  'unit/test_meta_postgres.c',
  'unit/test_meta_redis.c',
  'unit/test_meta_modbus.c',
  'unit/test_meta_mqtt.c',
  'unit/test_fr_stream.c',
  'unit/test_file_magic.c',
  'unit/test_file_detector.c',
  'unit/test_http_file_handler.c',
  'unit/test_ftp_file_handler.c',
  'unit/test_ipc_ring.c',
]

# Common test dependencies
test_deps = [dpi_engine_dep, cmocka_dep]

# Build simple tests with UNIT_TESTING
foreach test_src : simple_test_sources
  test_name = test_src.split('/')[-1].replace('.c', '')

  test_exe = executable(test_name,
    test_src,
    include_directories: inc_dir,
    dependencies: test_deps,
    c_args: cflags + ['-DUNIT_TESTING'],
  )

  test(test_name, test_exe, timeout: 30)
endforeach

# Build DPDK tests without UNIT_TESTING (avoids macro conflict)
foreach test_src : dpdk_test_sources
  test_name = test_src.split('/')[-1].replace('.c', '')

  test_exe = executable(test_name,
    test_src,
    include_directories: inc_dir,
    dependencies: test_deps,
    c_args: cflags,
  )

  test(test_name, test_exe, timeout: 30)
endforeach

# Offline throughput baseline (opt-in: timing-sensitive, not a unit test)
if get_option('enable_perf_baseline')
  test('perf_baseline',
    find_program('perf/run_perf_baseline.sh'),
    args: [meson.global_build_root()],
    timeout: 600,
    is_parallel: false,
  )
endif

# Integration tests (require DPDK)
if get_option('enable_integration_tests')
  subdir('integration')
endif

# Coverage configuration
if get_option('enable_coverage')
  coverage_args = ['--coverage', '-fprofile-arcs', '-ftest-coverage']
  add_project_arguments(coverage_args, language: 'c')
  add_project_link_arguments(coverage_args, language: 'c')
endif

# Performance tests (not run automatically, use 'run_perf_tests.sh')
executable('test_perf_hash',
  'perf/test_perf_hash.c',
  include_directories: inc_dir,
  dependencies: [dpi_engine_dep],
  c_args: cflags,
)

executable('test_perf_ipc',
  'perf/test_perf_ipc.c',
  include_directories: inc_dir,
  dependencies: [dpi_engine_dep],
  c_args: cflags,
)

# L3 DLP matcher throughput (smell report W1 decision data)
executable('test_perf_dlp',
  'perf/test_perf_dlp.c',
  include_directories: inc_dir,
  dependencies: [dpi_engine_dep],
  c_args: cflags,
)
