/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_file_magic.c - Unit tests for File Magic Detection
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#include <cmocka.h>

#include "filexfer/file_magic.h"

/* ============================================================================
 * Test Data - Magic Numbers
 * ============================================================================ */

/* PNG magic: 89 50 4E 47 0D 0A 1A 0A */
static const uint8_t png_magic[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52
};

/* JPEG magic: FF D8 FF */
static const uint8_t jpeg_magic[] = {
    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46,
    0x49, 0x46, 0x00, 0x01, 0x01, 0x01, 0x00, 0x48
};

/* GIF magic: GIF89a */
static const uint8_t gif_magic[] = {
    'G', 'I', 'F', '8', '9', 'a', 0x01, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x3B, 0x00, 0x00
};

/* PDF magic: %PDF- */
static const uint8_t pdf_magic[] = {
    '%', 'P', 'D', 'F', '-', '1', '.', '4',
    0x0A, 0x25, 0xE2, 0xE3, 0xCF, 0xD3, 0x0A, 0x31
};

/* ZIP magic: PK */
static const uint8_t zip_magic[] = {
    'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00
};

/* RAR magic: Rar! */
static const uint8_t rar_magic[] = {
    'R', 'a', 'r', '!', 0x1A, 0x07, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* 7Z magic */
static const uint8_t seven_z_magic[] = {
    '7', 'z', 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* ELF magic */
static const uint8_t elf_magic[] = {
    0x7F, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* EXE magic: MZ */
static const uint8_t exe_magic[] = {
    'M', 'Z', 0x90, 0x00, 0x03, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00
};

/* MP3 with ID3 tag */
static const uint8_t mp3_id3_magic[] = {
    'I', 'D', '3', 0x03, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x23, 0x54, 0x50, 0x45, 0x31, 0x00, 0x00
};

/* MP3 frame sync */
static const uint8_t mp3_framesync[] = {
    0xFF, 0xFB, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* WAV magic */
static const uint8_t wav_magic[] = {
    'R', 'I', 'F', 'F', 0x24, 0x00, 0x00, 0x00,
    'W', 'A', 'V', 'E', 0x66, 0x6D, 0x74, 0x20
};

/* FLAC magic */
static const uint8_t flac_magic[] = {
    'f', 'L', 'a', 'C', 0x00, 0x00, 0x00, 0x22,
    0x10, 0x00, 0x10, 0x00, 0x00, 0x1F, 0x00, 0x00
};

/* OGG magic */
static const uint8_t ogg_magic[] = {
    'O', 'g', 'g', 'S', 0x00, 0x02, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* SQLite magic */
static const uint8_t sqlite_magic[] = {
    'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f', 'o', 'r', 'm', 'a', 't', ' ', '3', 0x00
};

/* Java class magic */
static const uint8_t class_magic[] = {
    0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x34,
    0x00, 0x23, 0x0A, 0x00, 0x02, 0x00, 0x03, 0x07
};

/* RTF magic */
static const uint8_t rtf_magic[] = {
    '{', '\\', 'r', 't', 'f', '1', '\\', 'a',
    'n', 's', 'i', '\\', 'd', 'e', 'e', 'f'
};

/* BMP magic */
static const uint8_t bmp_magic[] = {
    'B', 'M', 0x36, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x36, 0x00, 0x00, 0x00, 0x28, 0x00
};

/* GZIP magic */
static const uint8_t gzip_magic[] = {
    0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x03, 0xCB, 0x48, 0xCD, 0xC9, 0xC9, 0x07
};

/* ============================================================================
 * Setup/Teardown
 * ============================================================================ */

static int test_setup(void **state)
{
    int ret = file_magic_init();
    assert_int_equal(ret, 0);
    return 0;
}

static int test_teardown(void **state)
{
    file_magic_cleanup();
    return 0;
}

/* ============================================================================
 * Basic Identification Tests
 * ============================================================================ */

static void test_identify_png(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(png_magic, sizeof(png_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_PNG);
    assert_int_equal(info->category, FILE_CAT_IMAGE);
    assert_string_equal(info->name, "PNG");
    assert_string_equal(info->extension, "png");
}

static void test_identify_jpeg(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(jpeg_magic, sizeof(jpeg_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_JPEG);
    assert_int_equal(info->category, FILE_CAT_IMAGE);
}

static void test_identify_gif(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(gif_magic, sizeof(gif_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_GIF);
}

static void test_identify_pdf(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(pdf_magic, sizeof(pdf_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_PDF);
    assert_int_equal(info->category, FILE_CAT_DOCUMENT);
}

static void test_identify_zip(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(zip_magic, sizeof(zip_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_ZIP);
    assert_int_equal(info->category, FILE_CAT_ARCHIVE);
}

static void test_identify_rar(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(rar_magic, sizeof(rar_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_RAR);
}

static void test_identify_7z(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(seven_z_magic, sizeof(seven_z_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_7Z);
}

static void test_identify_elf(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(elf_magic, sizeof(elf_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_ELF);
    assert_int_equal(info->category, FILE_CAT_EXECUTABLE);
}

static void test_identify_exe(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(exe_magic, sizeof(exe_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_EXE);
}

static void test_identify_mp3_id3(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(mp3_id3_magic, sizeof(mp3_id3_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_MP3);
    assert_int_equal(info->category, FILE_CAT_AUDIO);
}

static void test_identify_mp3_framesync(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(mp3_framesync, sizeof(mp3_framesync));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_MP3);
}

static void test_identify_wav(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(wav_magic, sizeof(wav_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_WAV);
}

static void test_identify_flac(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(flac_magic, sizeof(flac_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_FLAC);
}

static void test_identify_ogg(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(ogg_magic, sizeof(ogg_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_OGG);
}

static void test_identify_sqlite(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(sqlite_magic, sizeof(sqlite_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_SQLITE);
}

static void test_identify_class(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(class_magic, sizeof(class_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_CLASS);
}

static void test_identify_rtf(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(rtf_magic, sizeof(rtf_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_RTF);
}

static void test_identify_bmp(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(bmp_magic, sizeof(bmp_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_BMP);
}

static void test_identify_gzip(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(gzip_magic, sizeof(gzip_magic));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_GZ);
}

/* ============================================================================
 * Edge Case Tests
 * ============================================================================ */

static void test_identify_too_short(void **state)
{
    const file_type_info_t *info;
    uint8_t data[] = {0x89};  /* Too short for PNG */

    info = file_magic_identify(data, sizeof(data));
    /* Should not identify anything */
    assert_null(info);
}

static void test_identify_empty(void **state)
{
    const file_type_info_t *info;

    info = file_magic_identify(NULL, 0);
    assert_null(info);
}

static void test_identify_unknown(void **state)
{
    const file_type_info_t *info;
    uint8_t data[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    info = file_magic_identify(data, sizeof(data));
    /* Random data should not match anything specific */
    assert_null(info);
}

static void test_identify_text(void **state)
{
    const file_type_info_t *info;
    const char *text = "Hello, World! This is a plain text file.\nLine 2\nLine 3\n";

    info = file_magic_identify((const uint8_t *)text, strlen(text));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_TXT);
    assert_int_equal(info->category, FILE_CAT_TEXT);
}

static void test_identify_xml(void **state)
{
    const file_type_info_t *info;
    const char *xml = "<?xml version=\"1.0\"?>\n<root><element>data</element></root>";

    info = file_magic_identify((const uint8_t *)xml, strlen(xml));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_XML);
}

static void test_identify_html(void **state)
{
    const file_type_info_t *info;
    const char *html = "<!DOCTYPE html><html><head><title>Test</title></head></html>";

    info = file_magic_identify((const uint8_t *)html, strlen(html));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_HTML);
}

/* ============================================================================
 * Extension and MIME Tests
 * ============================================================================ */

static void test_by_extension(void **state)
{
    const file_type_info_t *info;

    info = file_magic_by_extension("png");
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_PNG);

    info = file_magic_by_extension("jpg");
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_JPEG);

    info = file_magic_by_extension(".pdf");  /* With dot */
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_PDF);

    info = file_magic_by_extension("UNKNOWN");
    assert_null(info);
}

static void test_by_mime_type(void **state)
{
    const file_type_info_t *info;

    info = file_magic_by_mime_type("image/png");
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_PNG);

    info = file_magic_by_mime_type("application/pdf");
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_PDF);

    info = file_magic_by_mime_type("application/unknown");
    assert_null(info);
}

static void test_get_info(void **state)
{
    const file_type_info_t *info;

    info = file_magic_get_info(FILE_TYPE_PNG);
    assert_non_null(info);
    assert_string_equal(info->name, "PNG");

    info = file_magic_get_info(FILE_TYPE_MAX);
    assert_null(info);

    info = file_magic_get_info(FILE_TYPE_UNKNOWN);
    assert_null(info);
}

static void test_check_type(void **state)
{
    bool result;

    result = file_magic_check_type(png_magic, sizeof(png_magic), FILE_TYPE_PNG);
    assert_true(result);

    result = file_magic_check_type(png_magic, sizeof(png_magic), FILE_TYPE_JPEG);
    assert_false(result);

    result = file_magic_check_type(NULL, 0, FILE_TYPE_PNG);
    assert_false(result);
}

/* ============================================================================
 * Utility Function Tests
 * ============================================================================ */

static void test_min_bytes(void **state)
{
    uint32_t min_bytes = file_magic_min_bytes();
    assert_true(min_bytes > 0);
    assert_true(min_bytes <= 64);  /* Reasonable limit */
}

static void test_magic_count(void **state)
{
    uint32_t count = file_magic_count();
    assert_true(count > 0);
    /* Should have at least 20 signatures */
    assert_true(count >= 20);
}

/* Table self-consistency: the type-info table is indexed by
 * file_type_id_t and is also the source for the extension and MIME
 * lookups, so a mismatch there silently breaks the extension comparison
 * in L0 and the MIME mapping in the metadata layer. */
static void test_type_info_table_consistency(void **state)
{
    int id;

    (void)state;

    for (id = 1; id < FILE_TYPE_MAX; id++) {
        const file_type_info_t *info = file_magic_get_info((file_type_id_t)id);
        const file_type_info_t *by_ext;
        const file_type_info_t *by_mime;

        assert_non_null(info);
        assert_int_equal(info->type_id, id);
        assert_non_null(info->name);
        assert_non_null(info->extension);
        assert_non_null(info->mime_type);

        by_ext = file_magic_by_extension(info->extension);
        assert_non_null(by_ext);
        /* Several types may share an extension; what matters is that the
         * lookup lands on a type with the same extension */
        assert_string_equal(by_ext->extension, info->extension);

        by_mime = file_magic_by_mime_type(info->mime_type);
        assert_non_null(by_mime);
        assert_string_equal(by_mime->mime_type, info->mime_type);
    }

    /* Out-of-range and unknown ids must be rejected, not wrap around */
    assert_null(file_magic_get_info(FILE_TYPE_UNKNOWN));
    assert_null(file_magic_get_info(FILE_TYPE_MAX));
    assert_null(file_magic_get_info((file_type_id_t)(FILE_TYPE_MAX + 5)));
}

/* A signature table entry whose type id falls outside the info table
 * would make identify() return an out-of-range pointer; every registered
 * signature must therefore point at a real type. Indirect check: an
 * identified type always has a non-empty name and a valid category. */
static void test_identified_types_are_valid(void **state)
{
    static const uint8_t png[] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };
    static const uint8_t pdf[] = { '%', 'P', 'D', 'F', '-', '1', '.', '7' };
    static const uint8_t zip[] = { 'P', 'K', 0x03, 0x04 };
    static const uint8_t elf[] = { 0x7f, 'E', 'L', 'F' };
    static const uint8_t exe[] = { 'M', 'Z' };
    static const uint8_t gz[] = { 0x1f, 0x8b };
    /* WAV needs the full 12-byte RIFF/WAVE header */
    static const uint8_t wav[] = { 'R', 'I', 'F', 'F', 0, 0, 0, 0,
                                   'W', 'A', 'V', 'E' };
    static const struct {
        const uint8_t *data;
        uint32_t len;
    } probes[] = {
        { png, sizeof(png) },
        { pdf, sizeof(pdf) },
        { zip, sizeof(zip) },
        { elf, sizeof(elf) },
        { exe, sizeof(exe) },
        { gz, sizeof(gz) },
        { wav, sizeof(wav) },
    };
    size_t i;

    (void)state;

    for (i = 0; i < sizeof(probes) / sizeof(probes[0]); i++) {
        const file_type_info_t *info =
            file_magic_identify(probes[i].data, probes[i].len);

        if (info == NULL) {
            fail_msg("probe %zu was not identified", i);
        }
        assert_true(info->type_id > FILE_TYPE_UNKNOWN);
        assert_true(info->type_id < FILE_TYPE_MAX);
        assert_true(info->name[0] != '\0');
        /* The pointer must come from the info table itself */
        assert_ptr_equal(info, file_magic_get_info(info->type_id));
        assert_true(info->category > FILE_CAT_UNKNOWN);
        assert_true(info->category < 9);
    }
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Basic identification tests */
        cmocka_unit_test_setup_teardown(test_identify_png, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_jpeg, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_gif, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_pdf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_zip, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_rar, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_7z, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_elf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_exe, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_mp3_id3, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_mp3_framesync, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_wav, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_flac, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_ogg, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_sqlite, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_class, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_rtf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_bmp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_gzip, test_setup, test_teardown),

        /* Edge case tests */
        cmocka_unit_test_setup_teardown(test_identify_too_short, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_empty, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_unknown, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_text, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_xml, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identify_html, test_setup, test_teardown),

        /* Table self-consistency */
        cmocka_unit_test_setup_teardown(test_type_info_table_consistency,
                                        test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_identified_types_are_valid,
                                        test_setup, test_teardown),

        /* Extension and MIME tests */
        cmocka_unit_test_setup_teardown(test_by_extension, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_by_mime_type, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_info, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_check_type, test_setup, test_teardown),

        /* Utility tests */
        cmocka_unit_test_setup_teardown(test_min_bytes, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_magic_count, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
