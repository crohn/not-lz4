#ifndef _NOT_LZ4_H_
#define _NOT_LZ4_H_

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint64_t content_size;
    uint32_t block_maxsize;
    bool has_block_checksum;
    bool has_content_checksum;
    bool has_content_size;
    bool has_dictionary_id;
    bool has_independent_blocks;
} lz4_params_t;

typedef enum {
    /** Operation successful */
    LZ4_OK = 0x0000,

    LZ4_ERR_INVALID_ARG = 0x0010,
    LZ4_ERR_INVALID_SRC_BUF,
    LZ4_ERR_INVALID_DST_BUF,

    // frame descriptor errors
    LZ4_ERR_FRAME_INVALID_MAGIC = 0x0020,
    LZ4_ERR_FRAME_UNSUPPORTED_VERSION,
    LZ4_ERR_FRAME_INVALID_RESERVED,
    LZ4_ERR_FRAME_INVALID_BLK_MAXSIZE,
    LZ4_ERR_FRAME_REQUIRED_CONTENT_SIZE,
    LZ4_ERR_FRAME_UNSUPPORTED_FEATURE,

    // data block errors
    LZ4_ERR_DATA_EXCEEDED_BLK_MAXSIZE = 0x0030,
    LZ4_ERR_DATA_INVALID_MATCH_OFFSET,

    LZ4_ERR_INTERNAL = 0xFFFF,
} lz4_status_t;

const char *lz4_strerror(lz4_status_t status);

lz4_status_t lz4_decode_header(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    lz4_params_t *params 
);

lz4_status_t lz4_decompress(
    const uint8_t **in_ptr,
    const uint8_t *in_end,
    uint8_t **out_ptr,
    const uint8_t *out_end,
    lz4_params_t *params
);

#endif /* _NOT_LZ4_H_ */

