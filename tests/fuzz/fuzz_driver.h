/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fuzz_driver.h - Standalone mutation-fuzz driver
 *
 * The project builds with gcc only (no clang on the reference
 * environment), so there is no coverage feedback: this driver runs a
 * target in a forked child per input, with a wall-clock watchdog, and
 * records any crash/timeout input for replay. Each target also exposes
 * LLVMFuzzerTestOneInput (see docs/FUZZING.md) so a clang build gets
 * real libFuzzer coverage-guided fuzzing from the same source.
 */

#ifndef FUZZ_DRIVER_H
#define FUZZ_DRIVER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A seed handed to the mutator */
struct fuzz_seed {
    const uint8_t *data;
    size_t size;
};

/**
 * @brief Target entry point (one input)
 * @return 0 on success; nonzero is reported as a target failure
 *
 * Crashes, sanitizer reports and watchdog hits are caught by the driver.
 */
int fuzz_one(const uint8_t *data, size_t size);

/**
 * @brief Seeds used when no corpus directory is given
 * @param seeds Output: static array (valid for the process lifetime)
 * @param count Output: number of seeds
 */
void fuzz_get_builtin_seeds(const struct fuzz_seed **seeds, size_t *count);

#ifdef __cplusplus
}
#endif

#endif /* FUZZ_DRIVER_H */
