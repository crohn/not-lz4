/* # Decompressor
 *
 * An LZ4-compliant decompressor:
 * - must be able to decompress at least one working set of parameters that
 *   conforms to the specification;
 * - may ignore checksums;
 * - whenever it does not support a specific parameter, it must produce a
 *   non-ambiguous error code and associated error message explaining which
 *   parameter is unsupported.
 *
 * # LZ4 Frame
 *
 *                  +-------------------+--------------------------+
 * LZ4 Frame Header | 4B | Magic Number | 3-15B | Frame Descriptor |
 *                  +-----------------+-+--------------------------++
 *                  | // | Data Block |    ...    | // | Data Block |
 *                  +---------------+-------------------------+-----+
 * LZ4 Frame Footer | 4B | End Mark | 0-4B | Content Checksum |
 *                  +---------------+-------------------------+
 *
 * ## Data Block
 *
 * +-----------------+-----------+-------------------------+
 * | 4B | Block Size | // | data | 0-4B | (Block Checksum) |
 * +-----------------+-----------+-------------------------+
 *
 */

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LZ4_RESERVED            0
#define LZ4_VERSION             0x01

#define LZ4_END_MARK            0x00000000

#define LZ4_MAGIC               0x184D2204

#define LZ4_FLG_LEN             1
#define LZ4_FLG_RESERVED_MASK   0x02
#define LZ4_FLG_VERSION         6
#define LZ4_FLG_BLK_INDEP       5
#define LZ4_FLG_BLK_CHKSUM      4
#define LZ4_FLG_CNT_SIZE        3
#define LZ4_FLG_CNT_CHKSUM      2

#define LZ4_BD_LEN              1
#define LZ4_BD_RESERVED_MASK    0x8F
#define LZ4_BD_MAXSIZE          4
#define LZ4_BD_MAXSIZE_MASK     0x07

#define LZ4_BLK_MAXSIZE_NA      0
#define LZ4_BLK_MAXSIZE_64_KB   64 * 1024
#define LZ4_BLK_MAXSIZE_256_KB  256 * 1024 
#define LZ4_BLK_MAXSIZE_1_MB    1024 * 1024
#define LZ4_BLK_MAXSIZE_4_MB    4 * 1024 * 1024 

#define LZ4_HEADER_CHKSUM_LEN   1

#define LZ4_DATA_BLK_SIZE_MASK  0x7FFFFFFF
#define LZ4_DATA_BLK_COMP_MASK  ~LZ4_DATA_BLK_SIZE_MASK

typedef enum {
    LZ4_OK = 0,
    LZ4_END,

    LZ4_ERR_GENERIC = 10,
    LZ4_ERR_INVALID_ARG,
    LZ4_ERR_INVALID_SRC_BUF,
    LZ4_ERR_INVALID_DST_BUF,

    // Frame Errors
    LZ4_ERR_FRAME_INVALID_MAGIC,
    LZ4_ERR_FRAME_INVALID_RESERVED,
    LZ4_ERR_FRAME_UNSUPPORTED_VERSION,
    LZ4_ERR_FRAME_UNSUPPORTED_FEATURE,
    LZ4_ERR_FRAME_INVALID_BLK_MAXSIZE,
    LZ4_ERR_FRAME_REQUIRED_CONTENT_SIZE,
    LZ4_ERR_DATA_EXCEEDED_BLK_MAXSIZE,
} lz4_error_code;

typedef struct {
    uint64_t content_size;
    uint32_t block_maxsize;
    bool has_independent_blocks;
    bool has_block_checksum;
    bool has_content_size;
    bool has_content_checksum;
    bool has_dictionary_id;
} lz4_fd_params;

typedef struct {
    uint32_t block_size;
    bool is_compressed;
} lz4_blk_params;

/**
 * read_u32_le() - Decode little-endian 4 bytes block to uint32_t.
 *
 * Starting from 'in_ptr', this function reads the next 4 bytes within 'in_end'
 * boundary and writes the result into 'out', applying bitwise shifts to
 * produce an 'uint32_t' value.
 *
 * For example, the hex sequence '01 02 03 04' becomes the integer '0x04030201'.
 *
 * In case of success, 'in_ptr' is advanced by 4 bytes, otherwise the pointer
 * is left untouched.
 *
 * Return:
 * * LZ4_OK                     - Decode successful
 * * LZ4_ERR_INVALID_ARG        - A provided argument was an invalid pointer
 * * LZ4_ERR_INVALID_SRC_BUF    - Not enough bytes within interval
 */
static lz4_error_code read_u32_le(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint32_t *out
) {
    if (!in_ptr || !*in_ptr || !in_end || !out) return LZ4_ERR_INVALID_ARG;
    if (*in_ptr + sizeof(uint32_t) > in_end) return LZ4_ERR_INVALID_SRC_BUF;

    *out = (uint32_t) (*in_ptr)[0] | 
            ((uint32_t) (*in_ptr)[1] << 8) |
            ((uint32_t) (*in_ptr)[2] << 16) |
            ((uint32_t) (*in_ptr)[3] << 24);

    *in_ptr += sizeof(uint32_t);

    return LZ4_OK;
}

/**
 * read_u64_le() - Decode little-endian 8 bytes block to uint64_t.
 *
 * Starting from 'in_ptr', this function reads the next 8 bytes within 'in_end'
 * boundary and writes the result into 'out', applying bitwise shifts to
 * produce an 'uint64_t' value.
 *
 * For example, the hex sequence '01 02 03 04 05 06 07 08' becomes the integer
 * '0x0807060504030201'.
 *
 * In case of success, 'in_ptr' is advanced by 8 bytes, otherwise the pointer
 * is left untouched.
 *
 * Return:
 * * LZ4_OK                     - Decode successful
 * * LZ4_ERR_INVALID_ARG        - A provided argument was an invalid pointer
 * * LZ4_ERR_INVALID_SRC_BUF    - Not enough bytes within interval
 */
static lz4_error_code read_u64_le(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint64_t *out
) {
    if (!in_ptr || !*in_ptr || !in_end || !out) return LZ4_ERR_INVALID_ARG;
    if (*in_ptr + sizeof(uint64_t) > in_end) return LZ4_ERR_INVALID_SRC_BUF;

    *out = (uint64_t) (*in_ptr)[0] |
            ((uint64_t) (*in_ptr)[1] << 8) |
            ((uint64_t) (*in_ptr)[2] << 16) |
            ((uint64_t) (*in_ptr)[3] << 24) |
            ((uint64_t) (*in_ptr)[4] << 32) |
            ((uint64_t) (*in_ptr)[5] << 40) |
            ((uint64_t) (*in_ptr)[6] << 48) |
            ((uint64_t) (*in_ptr)[7] << 56);

    *in_ptr += sizeof(uint64_t);

    return LZ4_OK;
}

/**
 * lz4_head_check_magic() - Check LZ4 magic number.
 *
 * This function checks that, starting from 'in_ptr', the next 4 bytes within
 * 'in_end' boundary contain the little-endian encoded LZ4 magic number.
 *
 * LZ4 magic number value is '0x184D2204', and is defined as 'LZ4_MAGIC'.
 *
 * This function expects valid pointers, 'LZ4_ERR_INVALID_ARG' and
 * 'LZ4_ERR_INVALID_SRC_BUF' are forwarded from 'read_u32_le'.
 *
 * In case of success, 'in_ptr' is advanced by magic number length (4 bytes),
 * otherwise the pointer is left untouched.
 *
 * Return:
 * * LZ4_OK                         - Magic number matches
 * * LZ4_ERR_FRAME_INVALID_MAGIC    - Magic number does not match
 * * LZ4_ERR_INVALID_ARG            - A provided argument was an invalid
 *                                    pointer
 * * LZ4_ERR_INVALID_SRC_BUF        - Not enough bytes within interval
 */
static lz4_error_code lz4_head_check_magic(
    const uint8_t **in_ptr,
    const uint8_t *in_end
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);

    uint32_t magic;
    const uint8_t *in = *in_ptr;

    lz4_error_code status = read_u32_le(&in, in_end, &magic);
    if (status != LZ4_OK) return status;

    if (magic != LZ4_MAGIC) return LZ4_ERR_FRAME_INVALID_MAGIC;

    *in_ptr = in;
    return LZ4_OK;
}

/**
 * lz4_head_decode_flg() - Decode LZ4 Frame Descriptor's FLG.
 *
 * FLG stands for "flag", in fact the FLG byte contains several LZ4
 * configuration flags. This function reads the byte after 'in_ptr', within
 * 'in_end' boundary, and decodes the flags, expanding them in 'params'. Note
 * that this function expects valid pointers.
 *
 * 'in_ptr' is advanced by 1 byte and 'params' values are updated only in case
 * of success, otherwise both are left untouched.
 *
 * The following reference table describes flag bit offsets. The 'supported'
 * column specifies whether the current implementation supports a feature or
 * not.
 *
 *  bit         description          supported
 * ----- --------------------------- ---------
 *  7-6 | Version                   | 0x01
 *    5 | Block Independence Flag   | ✓ (independent blocks only)
 *    4 | Block Checksum Flag       | ✗
 *    3 | Content Size Flag         | ✓
 *    2 | Content Checksum Flag     | ✗
 *    1 | Reserved                  | -
 *    0 | Dictionary ID Flag        | ✗
 *
 * The only supported LZ4 version is 1.
 *
 * The current implementation expects Content Size Flag to be set and an error
 * is returned if bit 3 is not set.
 *
 * Reserved bits must be set to '0' by spec, an error status is returned
 * otherwise.
 *
 * Return:
 * * LZ4_OK                                 - Decode successful
 * * LZ4_ERR_INVALID_SRC_BUF                - Not enough bytes within interval
 * * LZ4_ERR_FRAME_INVALID_RESERVED         - Reserved bits are not '0'
 * * LZ4_ERR_FRAME_UNSUPPORTED_VERSION      - Version bits are not '01'
 * * LZ4_ERR_FRAME_REQUIRED_CONTENT_SIZE    - Content Size bit is not '1'
 * * LZ4_ERR_FRAME_UNSUPPORTED_FEATURE      - Unsupported feature flag is '1'
 */
static lz4_error_code lz4_head_decode_flg(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    lz4_fd_params *params
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);
    assert(params != NULL);

    const uint8_t *in = *in_ptr;

    if (in + LZ4_FLG_LEN > in_end) return LZ4_ERR_INVALID_SRC_BUF;

    uint8_t flg = *in;
    if ((flg & LZ4_FLG_RESERVED_MASK) != LZ4_RESERVED)
        return LZ4_ERR_FRAME_INVALID_RESERVED;

    if ((flg >> LZ4_FLG_VERSION) != LZ4_VERSION)
        return LZ4_ERR_FRAME_UNSUPPORTED_VERSION;

    bool has_independent_blocks = (flg >> LZ4_FLG_BLK_INDEP) & 0x01;
    bool has_block_checksum = (flg >> LZ4_FLG_BLK_CHKSUM) & 0x01;
    bool has_content_size = (flg >> LZ4_FLG_CNT_SIZE) & 0x01;
    bool has_content_checksum = (flg >> LZ4_FLG_CNT_CHKSUM) & 0x01;
    bool has_dictionary_id = flg & 0x01;

    if (!has_content_size) return LZ4_ERR_FRAME_REQUIRED_CONTENT_SIZE;

    if (!has_independent_blocks || has_block_checksum ||
        has_content_checksum || has_dictionary_id
    ) {
        return LZ4_ERR_FRAME_UNSUPPORTED_FEATURE;
    }

    params->has_independent_blocks = has_independent_blocks;
    params->has_block_checksum = has_block_checksum;
    params->has_content_size = has_content_size;
    params->has_content_checksum = has_content_checksum;
    params->has_dictionary_id = has_dictionary_id;

    *in_ptr = in + LZ4_FLG_LEN;
    return LZ4_OK;
}

/* Decodes block maxsize from block descriptor's encoded value to the
 * corresponding value in bytes. */

/**
 * lz4_head_blk_maxsize()
 */
static uint32_t lz4_head_blk_maxsize(uint8_t bd) {
    switch ((bd >> LZ4_BD_MAXSIZE) & LZ4_BD_MAXSIZE_MASK) {
        case 4: return LZ4_BLK_MAXSIZE_64_KB;
        case 5: return LZ4_BLK_MAXSIZE_256_KB;
        case 6: return LZ4_BLK_MAXSIZE_1_MB;
        case 7: return LZ4_BLK_MAXSIZE_4_MB;
        default: return LZ4_BLK_MAXSIZE_NA;
    }
}


/* Decode LZ4 Frame Descriptor Block Descriptor (BD).
 *
 * BD is structured as follows:
 *
 *  bit   description
 * ----- ----------------
 *    7 | Reserved
 *  6-4 | Block Max Size
 *  3-0 | Reserved
 *
 * Reserved bits must be set to '0' by spec.
 *
 * Block max size is encoded as follows:
 *
 *  value  block max size
 * ------- --------------
 *    0-3 | n/a
 *      4 | 64 KB
 *      5 | 256 KB
 *      6 | 1 MB
 *      7 | 4 MB
 *
 * In case of success, LZ4_OK status is returned and `block_maxsize` in
 * provided `lz4_fd_params` is set to block max size value, in bytes.
 *
 * In case of failure, this function returns:
 * - LZ4_ERR_INVALID_SRC_BUF, when the provided block does not match FLG length;
 * - LZ4_ERR_FRAME_INVALID_RESERVED, when the reserved bits are not set to '0';
 * - LZ4_ERR_FRAME_INVALID_BLK_MAXSIZE, when the encoded maxsize is not valid. */
static lz4_error_code lz4_head_decode_bd(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    lz4_fd_params *params
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);
    assert(params != NULL);

    const uint8_t *in = *in_ptr;

    if (in + LZ4_BD_LEN > in_end) return LZ4_ERR_INVALID_SRC_BUF;

    uint8_t bd = *in;
    if ((bd & LZ4_BD_RESERVED_MASK) != LZ4_RESERVED)
        return LZ4_ERR_FRAME_INVALID_RESERVED;

    params->block_maxsize = lz4_head_blk_maxsize(bd);
    if (params->block_maxsize == LZ4_BLK_MAXSIZE_NA)
        return LZ4_ERR_FRAME_INVALID_BLK_MAXSIZE;

    *in_ptr = in + LZ4_BD_LEN;
    return LZ4_OK;
}

/* Decode LZ4 Frame Descriptor Content Size
 *
 * Content Size represents original, uncompressed size and is little-endian encoded.
 *
 * In case of success, LZ4_OK status is returned and `in_ptr` is advanced to
 * the end of Content Size block.
 *
 * In case of failure, this function returns little-endian decoding error
 * codes. */
static lz4_error_code lz4_head_decode_content_size(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    lz4_fd_params *params
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);
    assert(params != NULL);

    if (!params->has_content_size) return LZ4_OK;

    const uint8_t *in = *in_ptr;

    lz4_error_code status = read_u64_le(&in, in_end, &params->content_size);
    if (status != LZ4_OK) return status;

    *in_ptr = in;
    return LZ4_OK;
}

/* FIXME xxh32 has to be implemented. */
static lz4_error_code lz4_head_decode_header_checksum(
    const uint8_t **in_ptr,
    const uint8_t *in_end
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);

    if (*in_ptr + LZ4_HEADER_CHKSUM_LEN > in_end)
        return LZ4_ERR_INVALID_SRC_BUF;

    if (**in_ptr != 0xFF) return LZ4_ERR_GENERIC;

    *in_ptr += LZ4_HEADER_CHKSUM_LEN;
    return LZ4_OK;
}

/* Decode LZ4 Frame Descriptor.
 *
 * LZ4 Frame Descriptor includes:
 * - Flag [FLG] (1B), decoded into `lz4_fd_params` structure;
 * - Block Descriptor [BD] (1B), decoded into `lz4_fd_params` structure;
 * - Content Size (0-8B), optional, little-endian encoded; 
 * - Dictionary ID (0-4B), optional, little-endian encoded;
 * - Header Checksum (1B), checksum of the combined descriptor fields.
 *
 * Optional fields are present when their respective flag is set.
 *
 * In case of success, LZ4_OK status is returned and `in_ptr` is advanced to
 * the end of the Frame Descriptor block.
 *
 * In case of failure, a specific, LZ4 scoped error code is returned, and
 * `in_ptr` is left untouched. */
static lz4_error_code lz4_head_decode_frame_descr(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    lz4_fd_params *params
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);
    assert(params != NULL);

    lz4_error_code status = LZ4_ERR_GENERIC;
    const uint8_t *in = *in_ptr;

    status = lz4_head_decode_flg(&in, in_end, params);
    if (status != LZ4_OK) goto cleanup;

    status = lz4_head_decode_bd(&in, in_end, params);
    if (status != LZ4_OK) goto cleanup;

    status = lz4_head_decode_content_size(&in, in_end, params);
    if (status != LZ4_OK) goto cleanup;

    // TODO decode dictionary id
    
    status = lz4_head_decode_header_checksum(&in, in_end);
    if (status != LZ4_OK) goto cleanup;
    
    *in_ptr = in;
    return LZ4_OK;

cleanup:
    return status;
}

/* Decode LZ4 Frame Header
 *
 * LZ4 Frame Header includes:
 * - Magic Number (4B), checked to be valid;
 * - Frame Descriptor (3-15B), decoded into `lz4_fd_params` structure.
 *
 * In case of success, LZ4_OK status is returned and `in_ptr` is advanced to
 * the end of the header.
 *
 * In case of failure, a specific, LZ4 scoped error code is returned, and
 * `in_ptr` is left untouched. */
lz4_error_code lz4_decode_header(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    lz4_fd_params *params 
) {
    if (!in_ptr || !*in_ptr || !in_end || !params) return LZ4_ERR_INVALID_ARG;

    lz4_error_code status = LZ4_ERR_GENERIC;
    const uint8_t *in = *in_ptr;

    status = lz4_head_check_magic(&in, in_end);
    if (status != LZ4_OK) goto cleanup;

    status = lz4_head_decode_frame_descr(&in, in_end, params);
    if (status != LZ4_OK) goto cleanup;

    *in_ptr = in;
    return LZ4_OK;

cleanup:
    return status;
}

/* Decode Data Block's Block Size.
 *
 * Block Size is a 4 byte, little-endian encoded block that provides two
 * important information about the following data:
 * - the highest bit set to '1' indicates that the block is uncompressed, '0'
 *   instead means that it is LZ4-compressed;
 * - the remaining 31 bits encode the size in bytes of the following data
 *   block, checksum excluded if configured.
 *
 * In case of success, LZ4_OK status is returned, `in_ptr` is advanced to the
 * end of Block Size block and `lz4_blk_params` values will contain the configured TODO
 *
 * In case of failure, this function will return:
 * */
static lz4_error_code lz4_data_decode_blk_size(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint32_t block_maxsize,
    lz4_blk_params *params
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);

    uint32_t block_header;
    const uint8_t *in = *in_ptr;

    lz4_error_code status = read_u32_le(&in, in_end, &block_header);
    if (status != LZ4_OK) return status;

    if (block_header == LZ4_END_MARK) return LZ4_END;

    bool is_compressed = (block_header & LZ4_DATA_BLK_COMP_MASK) == 0;
    uint32_t block_size = block_header & LZ4_DATA_BLK_SIZE_MASK;

    if (is_compressed && block_size > block_maxsize)
        return LZ4_ERR_DATA_EXCEEDED_BLK_MAXSIZE;

    if (in + block_size > in_end) return LZ4_ERR_INVALID_SRC_BUF;

    params->is_compressed = is_compressed;
    params->block_size = block_size;
    
    *in_ptr = in;
    return LZ4_OK;
}

static lz4_error_code lz4_data_copy_uncompressed(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint8_t **out_ptr,
    const uint8_t *out_end,
    uint32_t block_size
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);
    assert(out_ptr != NULL && *out_ptr != NULL && out_end != NULL);

    if (*in_ptr + block_size > in_end) return LZ4_ERR_INVALID_SRC_BUF;
    if (*out_ptr + block_size > out_end) return LZ4_ERR_INVALID_DST_BUF;
    
    memcpy(*out_ptr, *in_ptr, block_size);

    *in_ptr += block_size;
    *out_ptr += block_size;
    return LZ4_OK;
}

/**/
static lz4_error_code lz4_decode_blocks(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint8_t **out_ptr,
    const uint8_t *out_end,
    lz4_fd_params *frm_params
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);
    assert(out_ptr != NULL && *out_ptr != NULL && out_end != NULL);
    assert(frm_params != NULL);

    lz4_error_code status = LZ4_ERR_GENERIC;

    const uint8_t *in = *in_ptr;
    uint8_t *out = *out_ptr;
    while (in < in_end) {
        lz4_blk_params blk_params = { 0 };

        status = lz4_data_decode_blk_size(&in, in_end, frm_params->block_maxsize, &blk_params);
        if (status == LZ4_END) break;
        if (status != LZ4_OK) goto cleanup;

        if (blk_params.is_compressed)
            printf("LZ4-compressed, size: %d\n", blk_params.block_size);
        else
            status = lz4_data_copy_uncompressed(&in, in_end, &out, out_end, blk_params.block_size);

        // TODO block checksum
    }

    *in_ptr = in;
    return LZ4_OK;

cleanup:
    return status;
}

/* LZ4 Decompressor.
 *
 * This decompressor implements LZ4 Block specification, so the input byte
 * stream must include compressed data and frame footer.
 *
 * The Frame Header has been already parsed into `lz4_fd_params`.
 *
 * In case of successful decompression, the function returns LZ4_OK status and
 * both `in_ptr` and `out_ptr` are advanced to the end of the input stream and
 * output buffer respectively.
 *
 * In case of failure, a specific, LZ4 scoped error code is returned, and both
 * `in_ptr` and `out_ptr` are left untouched. */
lz4_error_code lz4_decompress(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint8_t **out_ptr,
    const uint8_t *out_end,
    lz4_fd_params *params
) {
    if (!in_ptr || !*in_ptr || !in_end || !out_ptr || !*out_ptr || !out_end || !params)
        return LZ4_ERR_INVALID_ARG;

    const uint8_t *in = *in_ptr;
    uint8_t *out = *out_ptr;

    lz4_error_code status = lz4_decode_blocks(&in, in_end, &out, out_end, params);
    if (status != LZ4_OK) goto cleanup;

    // TODO lz4_decode_footer

    *in_ptr = in;
    *out_ptr = out;
    return LZ4_OK;

cleanup:
    return status;
}

// ====== test ======

int main(void) {
    uint8_t input[] = {
        0x04, 0x22, 0x4D, 0x18, // magic number
        // frame descriptor
        0x68, 0x40,                                     // FLG,  BD
        0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // (Content Size)
        0xFF,                                           // Header Checksum (FIXME DUMMY)
        // block start
        0x04, 0x00, 0x00, 0x80, // block size
        0xF0, 0xF1, 0xF2, 0xF3, // data
                                // no checksum
        // block end
        0x00, 0x00, 0x00, 0x00  // end mark
    };

    uint8_t *out_buffer = NULL;
    const uint8_t *input_ptr = input;
    const uint8_t *input_end = input + sizeof(input);

    lz4_error_code status = LZ4_ERR_GENERIC;
    lz4_fd_params params = { 0 };

    status = lz4_decode_header(&input_ptr, input_end, &params);
    if (status != LZ4_OK) goto cleanup;


    size_t out_size = params.content_size * sizeof(uint8_t);
    out_buffer = malloc(out_size);

    uint8_t *out_ptr = out_buffer;
    const uint8_t *out_end = out_ptr + out_size;

    status = lz4_decompress(&input_ptr, input_end, &out_ptr, out_end, &params);

    if (status == LZ4_OK) {
        out_ptr = out_buffer;
        printf("OUT \n");
        for (int j = 0; j < params.content_size; j++)
            printf("%X ", *(out_ptr++));
        printf("\n");
    }

cleanup:
    if (out_buffer != NULL)
        free(out_buffer);

    printf("status: %d\n", status);
    assert(status == LZ4_OK);

    return status;
}

