# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors

# Shared payload parsers (consumed by dpi / metadata / filexfer layers)
# Note: the proto_parser framework and the five custom protocol parsers are
# not yet wired into the datapath; exercised by tests/unit/test_proto_parser.c
parser_sources = files(
  'http_parser.c',
  'proto_parser.c',
  'proto_mysql.c',
  'proto_redis.c',
  'proto_modbus.c',
  'proto_mqtt.c',
  'proto_postgres.c',
)
