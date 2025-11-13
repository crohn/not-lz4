#include <lz4.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RUN_TEST(fn) \
    do { \
        int failed = tests_failed; \
        fn(); \
        tests_run++; \
        if (failed == tests_failed) { \
            fprintf(stderr, "[PASS] - %s\n", #fn); \
        } else { \
            fprintf(stderr, "[FAIL] - %s\n", #fn); \
        } \
    } while (0);

#define ASSERT_INT_EQ(left, right) \
    do { \
        long long _left = (long long)(left); \
        long long _right = (long long)(right); \
        if (_left != _right) { \
            fprintf(stderr, "Assertion '%s == %s' failed at line %d\n", #left, #right, __LINE__); \
            fprintf(stderr, "  Left: %lld\n", _left); \
            fprintf(stderr, " Right: %lld\n", _right); \
            tests_failed++; \
            return; \
        } \
    } while (0);

#define ASSERT_MEM_EQ(actual, expected, len) \
    do { \
        if (memcmp((actual), (expected), (len)) != 0) { \
            fprintf(stderr, "Assertion 'memcmp(%s, %s, %s) == 0' failed at line %d\n", \
                #actual, #expected, #len, __LINE__); \
            print_mem_diff((actual), (expected), (len)); \
            tests_failed++; \
            return; \
        } \
    } while (0);

#define ASSERT_NOT_NULL(ptr) \
    do { \
        if ((ptr) == NULL) { \
            fprintf(stderr, "Assertion '%s != NULL' failed at line %d\n", #ptr, __LINE__); \
            tests_failed++; \
            return; \
        } \
    } while (0);

static int tests_run = 0;
static int tests_failed = 0;

static void print_mem_diff(
    const uint8_t *actual,
    const uint8_t *expected,
    size_t len
) {
    fprintf(stderr, " Index | Actual | Expected\n");
    fprintf(stderr, "------- -------- ---------\n");
    for (size_t j = 0; j < len; j++)
        if (actual[j] != expected[j])
            fprintf(stderr, "   %-2zu  |  0x%02X  |   0x%02X\n", j, actual[j], expected[j]);
}

static void check_decompression(
    const uint8_t *input,
    size_t input_size,
    const uint8_t *expected,
    size_t expected_size
) {
    lz4_params_t params = { 0 };
    const uint8_t *in_ptr = input;
    const uint8_t *in_end = in_ptr + input_size;

    lz4_status_t status = lz4_decode_header(&in_ptr, in_end, &params);
    ASSERT_INT_EQ(status, LZ4_OK);
    ASSERT_INT_EQ(params.content_size, expected_size);

    uint8_t *out_start = malloc(params.content_size);
    ASSERT_NOT_NULL(out_start);

    uint8_t *out_ptr = out_start;
    const uint8_t *out_end = out_start + params.content_size;

    status = lz4_decompress(&in_ptr, in_end, &out_ptr, out_end, &params);
    ASSERT_INT_EQ(status, LZ4_OK);
    ASSERT_MEM_EQ(out_start, expected, params.content_size);

    free(out_start);
}

static void test_single_uncompressed_block(void) {
    uint8_t input[] = {
        0x04, 0x22, 0x4D, 0x18, // * [Magic Number]
        0x68, 0x40,             // * [Frame Descriptor] FLG, BD
        0x08, 0x00, 0x00, 0x00, // * (Content Size)
        0x00, 0x00, 0x00, 0x00, //
        0xFF,                   // * Header Checksum (FIXME dummy)
        0x08, 0x00, 0x00, 0x80, // * [Block] Block Size
        0x01, 0x02, 0x03, 0x04, // * [Data] Literals
        0x05, 0x06, 0x07, 0x08, //
        0x00, 0x00, 0x00, 0x00, // * [End Mark]
    };

    uint8_t expected[] = {
        0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08,
    };

    check_decompression(input, sizeof(input), expected, sizeof(expected));
}

static void test_single_compressed_block(void) {
    uint8_t input[] = {
        0x04, 0x22, 0x4D, 0x18, // * [Magic Number]
        0x68, 0x40,             // * [Frame Descriptor] FLG, BD
        0x0D, 0x00, 0x00, 0x00, // * (Content Size)
        0x00, 0x00, 0x00, 0x00, //
        0xFF,                   // * Header Checksum (FIXME dummy)
        0x0B, 0x00, 0x00, 0x00, // * [Block] Block Size
        0x81,                   // * [Seq] Token
        0x01, 0x02, 0x03, 0x04, // * Literals
        0x05, 0x06, 0x07, 0x08, //
        0x06, 0x00,             // * Match Offset
        0x00, 0x00, 0x00, 0x00, // * [End Mark]
    };

    uint8_t expected[] = {
        0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08,
        0x03, 0x04, 0x05, 0x06,
        0x07,
    };

    check_decompression(input, sizeof(input), expected, sizeof(expected));
}

static void test_final_sequence(void) {
    uint8_t input[] = {
        0x04, 0x22, 0x4D, 0x18, // * [Magic Number]
        0x68, 0x40,             // * [Frame Descriptor] FLG, BD
        0x18, 0x00, 0x00, 0x00, // * (Content Size)
        0x00, 0x00, 0x00, 0x00, //
        0xFF,                   // * Header Checksum (FIXME dummy)
        0x18, 0x00, 0x00, 0x00, // * [Block] Block Size
        0xA0,                   // * [Seq] Token
        0x01, 0x02, 0x03, 0x04, // * Literals
        0x05, 0x06, 0x07, 0x08, //
        0x09, 0x0A,             //
        0x0A, 0x00,             // * Match Offset
        0xA0,                   // * [Seq] Token
        0x11, 0x12, 0x13, 0x14, // * Literals
        0x15, 0x16, 0x17, 0x18, //
        0x19, 0x1A,             //
        0x00, 0x00, 0x00, 0x00, // * [End Mark]
    };

    uint8_t expected[] = {
        0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x01, 0x02,
        0x03, 0x04, 0x11, 0x12,
        0x13, 0x14, 0x15, 0x16,
        0x17, 0x18, 0x19, 0x1A,
    };

    check_decompression(input, sizeof(input), expected, sizeof(expected));
}

static void test_overlapping_match(void) {
    uint8_t input[] = {
        0x04, 0x22, 0x4D, 0x18, // * [Magic Number]
        0x68, 0x40,             // * [Frame Descriptor] FLG, BD
        0x18, 0x00, 0x00, 0x00, // * (Content Size)
        0x00, 0x00, 0x00, 0x00, //
        0xFF,                   // * Header Checksum (FIXME dummy)
        0x05, 0x00, 0x00, 0x00, // * [Block] Block Size
        0x1F,                   // * [Seq] Token
        0x41,                   // * Literals
        0x01, 0x00,             // * Match Offset
        0x04,                   // * Match Length Extension
        0x00, 0x00, 0x00, 0x00, // * [End Mark]
    };

    uint8_t expected[] = {
        0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41,
    };

    check_decompression(input, sizeof(input), expected, sizeof(expected));
}

static void test_multiple_blocks(void) {
    uint8_t input[] = {
        0x04, 0x22, 0x4D, 0x18, // * [Magic Number]
        0x68, 0x40,             // * [Frame Descriptor] FLG, BD
        0x11, 0x00, 0x00, 0x00, // * (Content Size)
        0x00, 0x00, 0x00, 0x00, //
        0xFF,                   // * Header Checksum (FIXME dummy)
        0x07, 0x00, 0x00, 0x00, // * [Block] Block Size
        0x40,                   // * [Seq] Token
        0x01, 0x02, 0x03, 0x04, // * Literals
        0x04, 0x00,             // * Match Offset
        0x08, 0x00, 0x00, 0x00, // * [Block] Block Size
        0x50,                   // * [Seq] Token
        0x11, 0x12, 0x13, 0x14, // * Literals
        0x15,                   //
        0x02, 0x00,             // * Match Offset
        0x00, 0x00, 0x00, 0x00, // * [End Mark]
    };

    uint8_t expected[] = {
        0x01, 0x02, 0x03, 0x04,
        0x01, 0x02, 0x03, 0x04,
        0x11, 0x12, 0x13, 0x14,
        0x15, 0x14, 0x15, 0x14,
        0x15,
    };

    check_decompression(input, sizeof(input), expected, sizeof(expected));
}

static void test_literal_length_extension(void) {
    uint8_t input[] = {
        0x04, 0x22, 0x4D, 0x18, // * [Magic Number]
        0x68, 0x40,             // * [Frame Descriptor] FLG, BD
        0x18, 0x00, 0x00, 0x00, // * (Content Size)
        0x00, 0x00, 0x00, 0x00, //
        0xFF,                   // * Header Checksum (FIXME dummy)
        0x17, 0x00, 0x00, 0x00, // * [Block] Block Size
        0xF1,                   // * [Seq] Token
        0x04,                   // * Literal Length Extension
        0x01, 0x02, 0x03, 0x04, // * Literals
        0x05, 0x06, 0x07, 0x08, //
        0x09, 0x0A, 0x0B, 0x0C, //
        0x0D, 0x0E, 0x0F, 0x10, //
        0x11, 0x12, 0x13,       //
        0x13, 0x00,             // * Match Offset
        0x00, 0x00, 0x00, 0x00, // * [End Mark]
    };

    uint8_t expected[] = {
        0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B, 0x0C,
        0x0D, 0x0E, 0x0F, 0x10,
        0x11, 0x12, 0x13, 0x01,
        0x02, 0x03, 0x04, 0x05,
    };

    check_decompression(input, sizeof(input), expected, sizeof(expected));
}

static void test_bad_magic_number(void) {
    lz4_params_t params = { 0 };
    uint8_t input[] = {
        0x00, 0x00, 0x00, 0x00, // * [Magic Number] *INVALID*
        0x68, 0x40,             // * [Frame Descriptor] FLG, BD
    };

    const uint8_t *in_ptr = input;
    const uint8_t *in_end = in_ptr + sizeof(input);

    lz4_status_t status = lz4_decode_header(&in_ptr, in_end, &params);
    ASSERT_INT_EQ(status, LZ4_ERR_FRAME_INVALID_MAGIC);
}

static void test_unsupported_version(void) {
    lz4_params_t params = { 0 };
    uint8_t input[] = {
        0x04, 0x22, 0x4D, 0x18, // * [Magic Number]
        0x88, 0x40,             // * [Frame Descriptor] FLG *INVALID VERSION*, BD
    };

    const uint8_t *in_ptr = input;
    const uint8_t *in_end = in_ptr + sizeof(input);

    lz4_status_t status = lz4_decode_header(&in_ptr, in_end, &params);
    ASSERT_INT_EQ(status, LZ4_ERR_FRAME_UNSUPPORTED_VERSION);
}

static void test_invalid_reserved_bits(void) {
    lz4_params_t params = { 0 };
    uint8_t input[] = {
        0x04, 0x22, 0x4D, 0x18, // * [Magic Number]
        0x6A, 0x40,             // * [Frame Descriptor] FLG *INVALID RESERVED*, BD
    };

    const uint8_t *in_ptr = input;
    const uint8_t *in_end = in_ptr + sizeof(input);

    lz4_status_t status = lz4_decode_header(&in_ptr, in_end, &params);
    ASSERT_INT_EQ(status, LZ4_ERR_FRAME_INVALID_RESERVED);
}

int main(void) {
    printf("Starting tests...\n\n");

    RUN_TEST(test_single_uncompressed_block);
    RUN_TEST(test_single_compressed_block);
    RUN_TEST(test_final_sequence);
    RUN_TEST(test_overlapping_match);
    RUN_TEST(test_multiple_blocks);
    RUN_TEST(test_literal_length_extension);

    RUN_TEST(test_bad_magic_number);
    RUN_TEST(test_unsupported_version);
    RUN_TEST(test_invalid_reserved_bits);

    printf("\n\n--- Summary ---\n");
    printf("Tests Run: %d\n", tests_run);
    printf("Tests Failed: %d\n\n", tests_failed);

    return 0;
}


/* DEBUG PRINT DATA 
    for (int j = 0; j < params.content_size; j++) {
        if (j % 8 == 0)
            printf("| ");
        printf("0x%02X ", *(out_start + j));
        if (j % 8 == 7)
            printf("|\n");
    }
*/
