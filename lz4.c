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

#define LZ4_BLK_MAXSIZE_64_KB   (64 * 1024)
#define LZ4_BLK_MAXSIZE_256_KB  (256 * 1024)
#define LZ4_BLK_MAXSIZE_1_MB    (1024 * 1024)
#define LZ4_BLK_MAXSIZE_4_MB    (4 * 1024 * 1024)

#define LZ4_HEADER_CHKSUM_LEN   1

#define LZ4_DATA_BLK_SIZE_LEN   4
#define LZ4_DATA_BLK_SIZE_MASK  0x7FFFFFFF
#define LZ4_DATA_BLK_COMP_MASK  ~LZ4_DATA_BLK_SIZE_MASK

#define LZ4_DATA_TKN_LEN        1
#define LZ4_DATA_TKN_LIT        4
#define LZ4_DATA_TKN_MATCH_MASK 0x0F
#define LZ4_DATA_TKN_MINMATCH   4

/**
 * * LZ4_OK ~ Operation successful
 * * LZ4_END ~ End Mark matched
 * * LZ4_ERR_DATA_EXCEEDED_BLK_MAXSIZE ~ Block size exceeds block max size
 * * LZ4_ERR_FRAME_INVALID_BLK_MAXSIZE ~ LZ4 block max size is invalid
 * * LZ4_ERR_FRAME_INVALID_MAGIC ~ LZ4 magic number does not match
 * * LZ4_ERR_FRAME_INVALID_RESERVED ~ Reserved bits are not '0'
 * * LZ4_ERR_FRAME_REQUIRED_CONTENT_SIZE ~ Content Size bit is not '1'
 * * LZ4_ERR_FRAME_UNSUPPORTED_FEATURE - Unsupported feature flag is '1'
 * * LZ4_ERR_FRAME_UNSUPPORTED_VERSION ~ Version bits are not '01'
 * * LZ4_ERR_INVALID_ARG ~ A provided argument was an invalid pointer
 * * LZ4_ERR_INVALID_SRC_BUF ~ Not enough bytes within input interval
 */
typedef enum {
    LZ4_OK = 0,
    LZ4_BLK_END,
    LZ4_END,

    LZ4_ERR_GENERIC = 10,
    LZ4_ERR_INVALID_ARG,
    LZ4_ERR_INVALID_SRC_BUF,
    LZ4_ERR_INVALID_DST_BUF,

    // Frame Errors
    LZ4_DATA_INVALID_MATCH_OFFSET,
    LZ4_ERR_DATA_EXCEEDED_BLK_MAXSIZE,
    LZ4_ERR_DATA_MISSING_END_MARK,
    LZ4_ERR_FRAME_INVALID_BLK_MAXSIZE,
    LZ4_ERR_FRAME_INVALID_MAGIC,
    LZ4_ERR_FRAME_INVALID_RESERVED,
    LZ4_ERR_FRAME_REQUIRED_CONTENT_SIZE,
    LZ4_ERR_FRAME_UNSUPPORTED_FEATURE,
    LZ4_ERR_FRAME_UNSUPPORTED_VERSION,
    LZ4_ERR_INVALID_MATCH_OFFSET,
} lz4_status;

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
    uint32_t size;
    bool is_compressed;
} lz4_block;

static lz4_status read_u16_le(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint16_t *out
) {
    if (!in_ptr || !*in_ptr || !in_end || !out) return LZ4_ERR_INVALID_ARG;
    if (*in_ptr + sizeof(uint16_t) > in_end) return LZ4_ERR_INVALID_SRC_BUF;

    *out = (uint16_t) (*in_ptr)[0] | ((uint16_t) (*in_ptr)[1] << 8);

    *in_ptr += sizeof(uint16_t);

    return LZ4_OK;
}

/**
 * read_u32_le() - Decode little-endian 4 bytes block to uint32_t.
 *
 * Starting from 'in_ptr', this function reads the next 4 bytes within 'in_end'
 * boundary and writes the result into 'out', applying bitwise shifts to
 * produce an 'uint32_t' value.
 *
 * For example, the hex sequence '01 02 03 04' becomes the integer '0x04030201'.
 *
 * Context:
 * This function advances 'in_ptr' by 4 bytes on success and leaves it
 * unchanged on failure.
 *
 * Return:
 * 'LZ4_OK' on successful decode, or an error code from 'lz4_status' on
 * failure. See 'lz4_status' documentation for complete error descriptions.
 */
static lz4_status read_u32_le(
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
 * Context:
 * This function advances 'in_ptr' by 8 bytes on success and leaves it
 * unchanged on failure.
 *
 * Return:
 * 'LZ4_OK' on successful decode, or an error code from 'lz4_status' on
 * failure. See 'lz4_status' documentation for complete error descriptions.
 */
static lz4_status read_u64_le(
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
 * copy_literal() ~ Copy input into output as-is.
 *
 * After validating that both 'in_ptr' and 'out_ptr' pointed memory has enough
 * room to contain 'block_size', this function copies 'block_size' bytes from
 * input into output.
 *
 * Context:
 * * This function expects valid pointers.
 * * This function advances 'in_ptr' by 'block_size' bytes on success and
 *   leaves it unchanged on failure.
 * * This function advances 'out_ptr' by 'block_size' bytes on success and
 *   leaves it unchanged on failure.
 *
 * Return:
 * 'LZ4_OK' on successful copy, or an error code from 'lz4_status' on
 * failure. See 'lz4_status' documentation for complete error descriptions.
 */
static lz4_status copy_literal(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint8_t **out_ptr,
    const uint8_t *out_end,
    uint32_t block_size
) {
    if (!in_ptr || !*in_ptr || !in_end || !out_ptr || !*out_ptr || !out_end)
        return LZ4_ERR_INVALID_ARG;

    if (*in_ptr + block_size > in_end) return LZ4_ERR_INVALID_SRC_BUF;
    if (*out_ptr + block_size > out_end) return LZ4_ERR_INVALID_DST_BUF;
    
    memcpy(*out_ptr, *in_ptr, block_size);

    *in_ptr += block_size;
    *out_ptr += block_size;
    return LZ4_OK;
}

/**
 * lz4_head_check_magic() - Check LZ4 magic number.
 *
 * Starting from 'in_ptr', this function reads the next 4 bytes within 'in_end'
 * boundary and validates the presence of LZ4 magic number.
 *
 * LZ4 magic number value is '0x184D2204', defined as 'LZ4_MAGIC', but being it
 * little-endian encoded the expected sequence is '04 22 4D 18'.
 *
 * Context:
 * * This function expects valid pointers.
 * * This function advances 'in_ptr' by 4 bytes on success and leaves it
 * unchanged on failure.
 *
 * Return:
 * 'LZ4_OK' on successful decode, or an error code from 'lz4_status' on
 * failure. See 'lz4_status' documentation for complete error descriptions.
 */
static lz4_status lz4_head_check_magic(
    const uint8_t **in_ptr,
    const uint8_t *in_end
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);

    uint32_t magic;
    const uint8_t *in = *in_ptr;

    lz4_status status = read_u32_le(&in, in_end, &magic);
    if (status != LZ4_OK) return status;

    if (magic != LZ4_MAGIC) return LZ4_ERR_FRAME_INVALID_MAGIC;

    *in_ptr = in;
    return LZ4_OK;
}

/**
 * lz4_head_decode_flg() - Decode LZ4 Frame Descriptor's FLG.
 *
 * FLG stands for "flag", in fact the FLG byte contains several LZ4
 * configuration flags. 
 *
 * Starting from 'in_ptr', this function reads the next byte within 'in_end'
 * boundary and decodes the flags, writing 'params'.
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
 * Reserved bits must be set to '0' by spec, an error status is returned
 * otherwise.
 *
 * Current Implementation:
 * * The only supported LZ4 version is '1'
 * * Content Size Flag must be set, 'LZ4_ERR_FRAME_REQUIRED_CONTENT_SIZE' is
 *   returned if bit 3 is not set
 *
 * Context:
 * * This function expects valid pointers.
 * * This function advances 'in_ptr' by 1 byte on success and leaves it
 *   unchanged on failure.
 * * This function updates 'params' flags on success and leaves it unchanged on
 *   failure.
 *
 * Return:
 * 'LZ4_OK' on successful decode, or an error code from 'lz4_status' on
 * failure. See 'lz4_status' documentation for complete error descriptions.
 */
static lz4_status lz4_head_decode_flg(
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

/**
 * lz4_head_blk_maxsize() - Decode LZ4 Block Descriptor's Block maximum size.
 *
 * Block maximum size is encoded in Block Descriptor's bits 6-4, 
 * eg. '0XXX 0000', therefore it encodes 8 possible values described in the
 * table below:
 *
 *  encoded   description
 * --------- -------------
 *     7    |     4 MB
 *     6    |     1 MB
 *     5    |   256 KB
 *     4    |    64 KB
 *   3-0    |     n/a
 *
 * Context:
 * * 'block_maxsize' is updated on success only.
 * * Block maximum size is used by the decoder to allocate memory. The block size
 *   actually refers to the uncompressed data size.
 *
 * Return:
 * 'LZ4_OK' on successful decode, or an error code from 'lz4_status' on
 * failure. See 'lz4_status' documentation for complete error descriptions.
 */
static inline lz4_status lz4_head_blk_maxsize(uint8_t bd, uint32_t *block_maxsize) {
    uint32_t size;

    switch ((bd >> LZ4_BD_MAXSIZE) & LZ4_BD_MAXSIZE_MASK) {
        case 4: size = LZ4_BLK_MAXSIZE_64_KB; break;
        case 5: size = LZ4_BLK_MAXSIZE_256_KB; break;
        case 6: size = LZ4_BLK_MAXSIZE_1_MB; break;
        case 7: size = LZ4_BLK_MAXSIZE_4_MB; break;
        default:
            return LZ4_ERR_FRAME_INVALID_BLK_MAXSIZE;
    }

    *block_maxsize = size;
    return LZ4_OK;
}

/**
 * lz4_head_decode_bd() - Decode LZ4 Frame Descriptor's BD.
 *
 * BD stands for "block descriptor". It contains information about block
 * maximum size allocation.
 *
 * Starting from 'in_ptr', this function reads the next byte within 'in_end'
 * boundary and decodes block maximum size, writing 'params'.
 *
 * The following reference table describes block descriptor's bit offsets:
 *
 *  bit         description         
 * ----- ---------------------------
 *    7 | Reserved                  
 *  6-4 | Block MaxSize             
 *  3-0 | Reserved                  
 *
 * Reserved bits must be set to '0' by spec, an error status is returned
 * otherwise.
 *
 * Context:
 * * This function expects valid pointers.
 * * This function advances 'in_ptr' by 1 byte on success and leaves it
 *   unchanged on failure.
 * * This function updates 'params' flags on success and leaves it unchanged on
 *   failure.
 *
 * Return:
 * 'LZ4_OK' on successful decode, or an error code from 'lz4_status' on
 * failure. See 'lz4_status' documentation for complete error descriptions.
 */
static lz4_status lz4_head_decode_bd(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    lz4_fd_params *params
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);
    assert(params != NULL);

    if (*in_ptr + LZ4_BD_LEN > in_end) return LZ4_ERR_INVALID_SRC_BUF;

    if ((**in_ptr & LZ4_BD_RESERVED_MASK) != LZ4_RESERVED)
        return LZ4_ERR_FRAME_INVALID_RESERVED;

    uint32_t block_maxsize;
    lz4_status status = lz4_head_blk_maxsize(**in_ptr, &block_maxsize);
    if (status != LZ4_OK) return status;

    params->block_maxsize = block_maxsize;

    *in_ptr += LZ4_BD_LEN;
    return LZ4_OK;
}

/**
 * lz4_head_decode_content_size() - Decode LZ4 Frame Descriptor's Content Size.
 *
 * Content Size encodes the original, uncompressed data size, in bytes.
 *
 * When 'has_content_size' flag is set, starting from 'in_ptr', this function
 * reads the next 8 bytes within 'in_end' boundary and decodes content size,
 * writing 'params'. 
 *
 * When 'has_content_size' flag is not set, this function does nothing.
 *
 * Context:
 * * This function expects valid pointers.
 * * This function advances 'in_ptr' by 8 bytes on success and leaves it
 *   unchanged on failure.
 *
 * Return:
 * 'LZ4_OK' on successful decode, or an error code from 'lz4_status' on
 * failure. See 'lz4_status' documentation for complete error descriptions.
 */
static lz4_status lz4_head_decode_content_size(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    lz4_fd_params *params
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);
    assert(params != NULL);

    if (!params->has_content_size) return LZ4_OK;

    const uint8_t *in = *in_ptr;

    uint64_t content_size;
    lz4_status status = read_u64_le(&in, in_end, &content_size);
    if (status != LZ4_OK) return status;

    params->content_size = content_size;

    *in_ptr = in;
    return LZ4_OK;
}

/**
 * lz4_head_decode_header_checksum() - XXX
 * 
 * TODO implement xxHash-32
 */
static lz4_status lz4_head_decode_header_checksum(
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

/** 
 * lz4_head_decode_frame_descr() - Decode LZ4 Frame Descriptor.
 *
 * LZ4 Frame Descriptor (FD) includes information about the compressed data,
 * and its full structure is:
 *
 *  -----------------------
 * | 1B | Flag [FLG]       | -> decoded into multiple flags
 *  ---- ------------------
 * | 1B | Block Descriptor | -> decoded into max block size
 *  ---- ------------------
 * |    |                  |
 * |(8B)| Content Size     | -> optional, little-endian, has_content_size flag
 * |    |                  |
 *  ---- ------------------
 * |    |                  |
 * |(4B)| Dictionary ID    | -> optional, little-endian, has_dictionary_id flag
 * |    |                  |
 *  ---- ------------------
 * | 1B | Header Checksum  | -> checksum of previous fields
 *  -----------------------
 *
 * Context:
 * * This function expects valid pointers.
 * * Optional fields are present when their respective flag are set in FLG.
 * * This function advances 'in_ptr' to the end of FD on success (3-15 bytes)
 *   and leaves it unchanged on failure.
 * * By effect of sub-calls, this function updates 'params' flags on success
 *   and leaves it unchanged on failure.
 *
 * Return:
 * 'LZ4_OK' on successful decode, or an error code from 'lz4_status' on
 * failure. See 'lz4_status' documentation for complete error descriptions.
 */
static lz4_status lz4_head_decode_frame_descr(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    lz4_fd_params *params
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);
    assert(params != NULL);

    lz4_status status;
    const uint8_t *in = *in_ptr;

    status = lz4_head_decode_flg(&in, in_end, params);
    if (status != LZ4_OK) return status;

    status = lz4_head_decode_bd(&in, in_end, params);
    if (status != LZ4_OK) return status;

    status = lz4_head_decode_content_size(&in, in_end, params);
    if (status != LZ4_OK) return status;

    // TODO decode dictionary id
    
    status = lz4_head_decode_header_checksum(&in, in_end);
    if (status != LZ4_OK) return status;
    
    *in_ptr = in;
    return LZ4_OK;
}

/**
 * lz4_decode_header() - Decode LZ4 Frame Header
 *
 * The combined Magic Number and Frame Descriptor fields can be called LZ4
 * Frame Header. 
 *
 *  --------------------------
 * |  4B   | Magic Number     |
 *  ------- ------------------
 * | 3-15B | Frame Descriptor |
 *  --------------------------
 *
 * This function validates LZ4 magic number and decodes Frame Descriptor into
 * 'params' structure.
 *
 * Context:
 * * This function advances 'in_ptr' to the end of Frame Header on success
 *   (7-19 bytes) and leaves it unchanged on failure.
 * * By effect of sub-calls, this function updates 'params' flags on success
 *   and leaves it unchanged on failure.
 *
 * Return:
 * 'LZ4_OK' on successful decode, or an error code from 'lz4_status' on
 * failure. See 'lz4_status' documentation for complete error descriptions.
 */
lz4_status lz4_decode_header(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    lz4_fd_params *params 
) {
    if (!in_ptr || !*in_ptr || !in_end || !params) return LZ4_ERR_INVALID_ARG;

    lz4_status status;
    const uint8_t *in = *in_ptr;

    status = lz4_head_check_magic(&in, in_end);
    if (status != LZ4_OK) return status;

    status = lz4_head_decode_frame_descr(&in, in_end, params);
    if (status != LZ4_OK) return status;

    *in_ptr = in;
    return LZ4_OK;
}

/**
 * lz4_data_decode_blk_size() - Decode Data Block's Block Size.
 *
 * Block Size is a 4 byte, little-endian encoded data block that carries two
 * pieces of information. The highest bit set to '1' means that the block is
 * uncompressed, while a '0' means that it is LZ4-compressed. The remaning 31
 * bits encode the size in bytes of the data block that follows, checksum
 * excluded.
 *
 * Example: 
 * * The sequence '40 00 00 80' is decoded into the value '0x80000040' and
 *   indicates an uncompressed block of 64 bytes.
 * * The sequence '40 00 00 00' is decoded into the value '0x00000040' and
 *   indicates a compressed block of 64 bytes.
 * * The sequence '00 00 00 80' is an uncompressed block of size '0'.
 * * The sequence '00 00 00 00' is End Mark.
 *
 * Context:
 * * This function expects valid pointers.
 * * This function advances 'in_ptr' by 4 bytes on success and leaves it
 *   unchanged on failure.
 * * This function updates 'params' on success and leaves it unchanged on
 *   failure.
 *
 * Return:
 * 'LZ4_OK' on successful decode, or an error code from 'lz4_status' on
 * failure. See 'lz4_status' documentation for complete error descriptions.
 */
static lz4_status lz4_data_decode_blk_size(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint32_t block_maxsize,
    lz4_block *params
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);

    uint32_t block_header;
    const uint8_t *in = *in_ptr;

    lz4_status status = read_u32_le(&in, in_end, &block_header);
    if (status != LZ4_OK) return status;

    if (block_header == LZ4_END_MARK) return LZ4_END;

    bool is_compressed = (block_header & LZ4_DATA_BLK_COMP_MASK) == 0;
    uint32_t block_size = block_header & LZ4_DATA_BLK_SIZE_MASK;

    if (is_compressed && block_size > block_maxsize) {
        return LZ4_ERR_DATA_EXCEEDED_BLK_MAXSIZE;
    }

    if (in + block_size > in_end) return LZ4_ERR_INVALID_SRC_BUF;

    params->is_compressed = is_compressed;
    params->size = block_size;
    
    *in_ptr = in;
    return LZ4_OK;
}

/**
 * lz4_data_read_token() - Decode LZ4 Block Token.
 *
 * LZ4 Block Token is a byte separated into two 4-bits fields:
 *
 *        ----------------
 * Token | 1B | HHHH LLLL |
 *        ----------------
 *
 * Th high-bits (H) represent literal length, while the lower-bits (L)
 * represent the match length.
 *
 * Context:
 * * This function expects valid pointers.
 * * This function advances 'in_ptr' by one byte on success and leaves it
 *   unchanged on failure.
 * * This function sets 'literal_len' to the value stored in token's high-bits
 *   on success and leaves the pointer unchanged on failure.
 * * This function sets 'match_len' to the value stored in token's lower-bits
 *   plus the minimum mandatory match (equal to 4 bytes) on success and leaves
 *   the pointer unchanged on failure.
 *
 * Return:
 * 'LZ4_OK' on successful decode, or an error code from 'lz4_status' on
 * failure. See 'lz4_status' documentation for complete error descriptions.
 */
static lz4_status lz4_data_read_token(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint32_t *literal_len,
    uint32_t *match_len
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);

    if (*in_ptr + LZ4_DATA_TKN_LEN > in_end) return LZ4_ERR_INVALID_SRC_BUF;

    *literal_len = **in_ptr >> LZ4_DATA_TKN_LIT;
    *match_len = (**in_ptr & LZ4_DATA_TKN_MATCH_MASK);

    *in_ptr += LZ4_DATA_TKN_LEN;
    return LZ4_OK;
}

/**
 * lz4_data_decode_ext() - Decode Block Literal Length Extension.
 *
 * Literal length's high-bits' value of '0xF' is special, because it means that
 * more bytes are required to indicate the full length of the literal. Each
 * additional byte represents a value from '0x0' to '0xFF', which will be added
 * to the previous value to produce the total length. We'll keep adding to
 * 'literal_len' until a non-'0xFF' byte is found.
 */
static lz4_status lz4_data_decode_ext(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint32_t *len
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);

    if (*len != 0xF) return LZ4_OK;

    const uint8_t *in = *in_ptr;

    while (in < in_end) {
        uint8_t ext = *(in++);
        *len += ext;

        if (ext != 0xFF) {
            *in_ptr = in;
            return LZ4_OK;
        }
    }

    return LZ4_ERR_INVALID_SRC_BUF;
}





/**
 * lz4_data_decompress_block() - 
 *
 * An LZ4 compressed block is composed of sequences.
 *
 * A sequence is a suite of literals, followed by a match copy operation.
 *
 * Each sequence starts with a token of one byte length separated into two 4-bits
 * fields, eg. 'HHHH LLLL' 
 *
 * The high-bits (H) of the tokens represent literal length. The lower-bits (L)
 * represent the match length.
 *
 *  ------------------------
 * | 1B | Token (HHHH LLLL) | -> (H) literal length, (L) match length
 *  ---- -------------------
 * |    |                   |
 * | // | Literal Len Ext   | -> when 'H=0xF', accumulate length extension
 * |    |                   |    while byte value is '0xFF'
 *  ---- -------------------
 * |    |                   |
 * | // | Literals          | -> length of this is 'H+LenExt'
 * |    |                   |
 *  ---- -------------------
 * |    |                   |
 * | 2B | Offset            | -> max 0xFFFF, 0x0 is invalid
 * |    |                   |    this means: go back OFFSET positions
 *  ---- -------------------
 * |    |                   |
 * | // | Match Len Ext     | -> when 'L=0xF', accumulate length extension
 * |    |                   |    total match len is '4+L+LenExt'
 *  ------------------------
 *
 */

/**
 * lz4_decompress_blocks() - Decompress LZ4 Data Blocks.
 *
 * LZ4 Data Blocks are chunks of either uncompressed or compressed data that
 * also include some metadata, like block size and checksum. The structure is
 * the following:
 *
 *  -----------------------
 * |  4B  | Block Size     |
 *  ---- ------------------
 * |  //  | Data           |
 *  ---- ------------------
 * |(0-4B)| Block Checksum |
 *  ---- ------------------
 *
 * The special Block Size value of '0x00000000' means End Mark and represents
 * the end of the LZ4 frame.
 *
 * This function goes through the LZ4 input data identifying Data Blocks until
 * End Mark is found.
 *
 * Context:
 * * This function expects valid pointers.
 * * This function advances 'in_ptr' to the end of the block.
 * * FIXME This function advances 'out_ptr' to the end of the block.
 * * By effect of sub-calls, this function updates 'params' flags on success
 *   and leaves it unchanged on failure.
 *
 * Return:
 * 'LZ4_OK' on successful decode, or an error code from 'lz4_status' on
 * failure. See 'lz4_status' documentation for complete error descriptions.
 */

static lz4_status lz4_data_decode_sequence(
    const uint8_t **in_ptr,
    const uint8_t *in_end, // this is block end
    uint8_t **out_ptr,
    const uint8_t *out_start,
    const uint8_t *out_end
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);
    assert(out_ptr != NULL && *out_ptr != NULL && out_start != NULL && out_end != NULL);

    const uint8_t *in = *in_ptr;
    uint8_t *out = *out_ptr;

    uint32_t literal_len;
    uint32_t match_len;

    lz4_status status = lz4_data_read_token(
        &in, in_end, &literal_len, &match_len
    );
    if (status != LZ4_OK) return status;

    status = lz4_data_decode_ext(&in, in_end, &literal_len);
    if (status != LZ4_OK) return status;
    if (in + literal_len > in_end) return LZ4_ERR_INVALID_SRC_BUF;

    status = copy_literal(&in, in_end, &out, out_end, literal_len);
    if (status != LZ4_OK) return status;

    // Last LZ4 block ends with literal
    if (in == in_end) {
        *in_ptr = in;
        *out_ptr = out;
        return LZ4_BLK_END;
    }

    uint16_t match_offset;
    status = read_u16_le(&in, in_end, &match_offset);
    if (status != LZ4_OK) return status;

    const uint8_t *match_src = out - match_offset;
    if (match_offset == 0 || match_src < out_start)
        return LZ4_ERR_INVALID_MATCH_OFFSET;

    status = lz4_data_decode_ext(&in, in_end, &match_len);
    if (status != LZ4_OK) return status;

    match_len += LZ4_DATA_TKN_MINMATCH;
    if (out + match_len > out_end) return LZ4_ERR_INVALID_DST_BUF;

    // use memmove because 'out' and 'match_src' may overlap
    memmove(out, match_src, match_len);
    out += match_len;

    *out_ptr = out;
    *in_ptr = in;

    return LZ4_OK;
}

static lz4_status lz4_data_decompress_block(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint8_t **out_ptr,
    const uint8_t *out_start,
    const uint8_t *out_end,
    lz4_fd_params *params
) {
    assert(in_ptr != NULL && *in_ptr != NULL && in_end != NULL);
    assert(params != NULL);

    lz4_block block;
    const uint8_t *in = *in_ptr;
    uint8_t *out = *out_ptr;

    lz4_status status = lz4_data_decode_blk_size(
        &in, in_end, params->block_maxsize, &block
    );
    if (status != LZ4_OK) return status;

    const uint8_t *block_end = in + block.size;
    if (block_end > in_end) return LZ4_ERR_INVALID_SRC_BUF;

    if (block.is_compressed) {
        while (in < block_end) {
            status = lz4_data_decode_sequence(&in, block_end, &out, out_start, out_end);
            if (status == LZ4_BLK_END) break;
            if (status != LZ4_OK) return status;
        }

        if (in != block_end) return LZ4_ERR_INVALID_SRC_BUF;
    } else {
        status = copy_literal(&in, in_end, &out, out_end, block.size);
        if (status != LZ4_OK) return status;
    }

    *in_ptr = in;
    *out_ptr = out;
    return LZ4_OK;
}

/** 
 * lz4_decompress() - LZ4 Decompressor.
 *
 * This function decompresses LZ4-compressed data, implementing LZ4 Frame and
 * Block specifications.
 *
 * Context:
 * * This function expects the Frame Descriptor to be parsed into
 *   'lz4_fd_params', so 'in_ptr' should point to the start of the first Data
 *   Block.
 * * This function advances 'in_ptr' to the end of the compressed data on
 *   success and leaves it unchanged on failure.
 * * This function advances 'out_ptr' to the end of the output buffer on
 *   success and leaves it unchanged on failure.
 *
 * Return:
 * 'LZ4_OK' on successful decompression, or an error code from 'lz4_status'
 * on failure. See 'lz4_status' documentation for complete error
 * descriptions.
 */
lz4_status lz4_decompress(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint8_t **out_start,
    const uint8_t *out_end,
    lz4_fd_params *params
) {
    if (!in_ptr || !*in_ptr || !in_end || !out_start || !*out_start || !out_end || !params)
        return LZ4_ERR_INVALID_ARG;

    const uint8_t *in = *in_ptr;
    uint8_t *out = *out_start;

    lz4_status status; 
    while (true) {
        status = lz4_data_decompress_block(
            &in, in_end, &out, (const uint8_t *)out_start, out_end, params
        );

        if (status == LZ4_END) break;

        if (status != LZ4_OK) return status;
    }

    // TODO lz4_decode_footer

    *in_ptr = in;
    *out_start = out;
    return LZ4_OK;
}

// ====== test ======

int main(void) {
    uint8_t input[] = {
        0x04, 0x22, 0x4D, 0x18, // magic number
        // frame descriptor
        0x68, 0x40,                                     // FLG,  BD
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // (Content Size)
        0xFF,                                           // Header Checksum (FIXME DUMMY)

        // BLOCK ~ start
        0x12, 0x00, 0x00, 0x00, // block size
                                
        // >> SEQ ~ start
        // >> SEQ ~ token
        0x80, 
        // >> SEQ ~ literal
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        // >> SEQ ~ offset
        0x08, 0x00,
        // >> SEQ ~ end
        
        // >> SEQ ~ start
        // >> SEQ ~ token
        0x40, 
        // >> SEQ ~ literal
        0x21, 0x22, 0x23, 0x24,
        // >> SEQ ~ offset
        0x04, 0x00,
        // >> SEQ ~ end

        // BLOCK ~ no checksum
        // BLOCK ~ end

        0x00, 0x00, 0x00, 0x00  // end mark
    };

    uint8_t *out_buffer = NULL;
    const uint8_t *input_ptr = input;
    const uint8_t *input_end = input + sizeof(input);

    lz4_status status;
    lz4_fd_params params = { 0 };

    status = lz4_decode_header(&input_ptr, input_end, &params);
    if (status != LZ4_OK) goto cleanup;

    size_t out_size = params.content_size;
    out_buffer = malloc(out_size);

    uint8_t *out_ptr = out_buffer;
    const uint8_t *out_end = out_ptr + out_size;

    status = lz4_decompress(&input_ptr, input_end, &out_ptr, out_end, &params);

    if (status == LZ4_OK) {
        out_ptr = out_buffer;
        printf("OUT \n");
        for (int j = 0; j < params.content_size; j++) {
            printf("%02X ", *(out_ptr++));
            if (j % 8 == 7)
                printf("\n");
        }
        printf("\n");
    }

cleanup:
    if (out_buffer != NULL)
        free(out_buffer);

    printf("status: %d\n", status);
    assert(status == LZ4_OK);

    return status;
}

