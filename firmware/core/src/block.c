/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "nona/block.h"

#include <string.h>

#include "nona/coap.h"

enum {
    SMALLEST = 16,
    MAX_NUMBER = 0xfffff /* 20 bits */
};

uint8_t nona_block_answer(nona_block_status status)
{
    switch (status) {
    case NONA_BLOCK_LENGTH: return NONA_COAP_BAD_OPTION;
    case NONA_BLOCK_INCOMPLETE: return NONA_COAP_INCOMPLETE;
    case NONA_BLOCK_TOO_LARGE: return NONA_COAP_TOO_LARGE;
    default: return NONA_COAP_BAD_REQUEST;
    }
}

nona_block_status nona_block_read(nona_bytes value, nona_block *block)
{
    *block = (nona_block){0};
    if (value.size > 3) {
        return NONA_BLOCK_LENGTH;
    }
    uint32_t number = 0;
    for (size_t i = 0; i < value.size; i++) {
        number = number << 8 | value.data[i];
    }
    const uint32_t size = (uint32_t)SMALLEST << (number & 7);
    if (size > NONA_BLOCK_LARGEST) {
        return NONA_BLOCK_SIZE;
    }
    *block = (nona_block){.number = number >> 4, .size = (uint16_t)size, .more = (number & 8) != 0};
    return NONA_BLOCK_OK;
}

nona_block_value nona_block_write(nona_block block)
{
    uint32_t number = block.number << 4 | (block.more ? 8u : 0u);
    for (uint32_t size = block.size; size > SMALLEST; size /= 2) {
        number++;
    }
    const uint8_t all[] = {(uint8_t)(number >> 16 & 0xff), (uint8_t)(number >> 8 & 0xff),
                           (uint8_t)(number & 0xff)};
    nona_block_value value = {{0}, 0};
    for (size_t i = 0; i < sizeof all; i++) {
        if (all[i] != 0 || value.size > 0) {
            value.bytes[value.size++] = all[i];
        }
    }
    return value;
}

/* Finds the block of this size that begins here. Every begin is a multiple of the size. */
static nona_block_status block_at(uint32_t begin, uint16_t size, nona_block *block)
{
    const uint32_t number = begin / size;
    if (number > MAX_NUMBER) {
        return NONA_BLOCK_NO_SUCH;
    }
    *block = (nona_block){.number = number, .size = size};
    return NONA_BLOCK_OK;
}

static uint16_t smaller(uint16_t a, uint16_t b)
{
    return a < b ? a : b;
}

nona_block_status nona_block_after(nona_block sent, nona_block confirmed, nona_block *next)
{
    *next = (nona_block){0};
    if (confirmed.number != sent.number) {
        return NONA_BLOCK_OTHER;
    }
    return block_at((sent.number + 1) * sent.size, smaller(sent.size, confirmed.size), next);
}

nona_block_status nona_block_cut(size_t total, uint16_t largest, const nona_block *asked,
                                 nona_part *part)
{
    *part = (nona_part){0};
    if (asked == NULL && total <= largest) {
        part->size = total;
        return NONA_BLOCK_OK;
    }
    nona_block block = {.size = largest};
    if (asked != NULL) {
        const nona_block_status status =
            block_at(asked->number * asked->size, smaller(asked->size, largest), &block);
        if (status != NONA_BLOCK_OK) {
            return status;
        }
    }
    const size_t begin = (size_t)block.number * block.size;
    if (begin > 0 && begin >= total) {
        return NONA_BLOCK_NO_SUCH;
    }
    const size_t left = total - begin;
    block.more = left > block.size;
    *part = (nona_part){
        .has_block = true,
        .block = block,
        .begin = begin,
        .size = block.more ? block.size : left,
    };
    return NONA_BLOCK_OK;
}

void nona_body_begin(nona_body *body, size_t limit)
{
    *body = (nona_body){.limit = limit};
}

static bool has_same_mark(const nona_body *body, const nona_bytes *mark)
{
    if (mark == NULL || !body->has_mark) {
        return mark == NULL && !body->has_mark;
    }
    return mark->size == body->mark_size &&
           (mark->size == 0 || memcmp(mark->data, body->mark, mark->size) == 0);
}

nona_block_status nona_body_put(nona_body *body, const nona_block *block, const nona_bytes *mark,
                                size_t size, size_t *begin, bool *is_complete)
{
    *begin = 0;
    *is_complete = false;
    if (mark != NULL && mark->size > sizeof body->mark) {
        mark = NULL;
    }
    const bool more = block != NULL && block->more;
    if (block != NULL && (size > block->size || (more && size < block->size))) {
        return NONA_BLOCK_PAYLOAD;
    }
    const size_t start = block != NULL ? (size_t)block->number * block->size : 0;
    if (start > 0 && (!body->is_open || start != body->next || !has_same_mark(body, mark))) {
        return NONA_BLOCK_INCOMPLETE;
    }
    if (start > body->limit || size > body->limit - start) {
        return NONA_BLOCK_TOO_LARGE;
    }
    body->next = start + size;
    body->is_open = more;
    body->has_mark = mark != NULL;
    body->mark_size = mark != NULL ? (uint8_t)mark->size : 0;
    if (body->mark_size > 0) {
        memcpy(body->mark, mark->data, mark->size);
    }
    *begin = start;
    *is_complete = !more;
    return NONA_BLOCK_OK;
}
