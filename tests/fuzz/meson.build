# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# Standalone fuzz targets. The reference build environment has gcc only,
# so the driver is a fork-per-input mutation fuzzer (tests/fuzz/fuzz_driver.c);
# each target file also exposes LLVMFuzzerTestOneInput for clang builds
# (docs/FUZZING.md).

fuzz_driver_src = files('fuzz_driver.c')

fuzz_targets = {
  'fuzz_scan_unpack': 'fuzz_scan_unpack.c',
  'fuzz_http_parser': 'fuzz_http_parser.c',
  'fuzz_scan_l0': 'fuzz_scan_l0.c',
  'fuzz_scan_dlp': 'fuzz_scan_dlp.c',
  'fuzz_scan_ac': 'fuzz_scan_ac.c',
  'fuzz_tls_cert': 'fuzz_tls_cert.c',
  'fuzz_ids_rule': 'fuzz_ids_rule.c',
  'fuzz_meta': 'fuzz_meta.c',
  'fuzz_file_magic': 'fuzz_file_magic.c',
}

foreach name, src : fuzz_targets
  executable(name,
    files(src),
    fuzz_driver_src,
    include_directories: inc_dir,
    dependencies: [dpi_engine_dep],
    c_args: cflags + ['-DFUZZ_STANDALONE'],
  )
endforeach
