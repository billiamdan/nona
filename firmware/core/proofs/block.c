/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The proof that src/block.c cuts bodies and puts them together without a gap, an overlap or
 * a byte outside: for every size of a body and of a block, and for every value of an option.
 */

#include "claims.h"
#include "nona/block.h"

enum { MAX_NUMBER = 0xfffff };

static bool is_block(const nona_block *block)
{
    const uint16_t size = block->size;
    return block->number <= MAX_NUMBER &&
           (size == 16 || size == 32 || size == 64 || size == 128 || size == 256 || size == 512 ||
            size == 1024);
}

static nona_block any_block(void)
{
    const nona_block block = {nondet_uint32(), nondet_uint16(), nondet_bool()};
    ASSUME(is_block(&block));
    return block;
}

static size_t begin_of(nona_block block)
{
    return (size_t)block.number * block.size;
}

void step_read(void)
{
    const nona_bytes value = any_bytes();
    nona_block block;
    const nona_block_status status = nona_block_read(value, &block);
    if (status == NONA_BLOCK_OK) {
        REACHED("a block");
        CLAIM(is_block(&block) && value.size <= 3, "it can exist");
    } else {
        REACHED("none");
        CLAIM(status == (value.size > 3 ? NONA_BLOCK_LENGTH : NONA_BLOCK_SIZE),
              "there are two reasons");
        CLAIM(block.number == 0 && block.size == 0 && !block.more, "and nothing is left");
    }
}

void step_there_and_back(void)
{
    const nona_block block = any_block();
    const nona_block_value value = nona_block_write(block);
    nona_block read;
    CLAIM(value.size <= 3 && (value.size == 0 || value.bytes[0] != 0), "it has the shortest form");
    CLAIM(nona_block_read((nona_bytes){value.bytes, value.size}, &read) == NONA_BLOCK_OK,
          "it can be read");
    REACHED("a value");
    CLAIM(read.number == block.number && read.size == block.size && read.more == block.more,
          "and it is the same");
}

/* Whatever is asked for, the part is one of the body. */
void step_cut(void)
{
    const size_t total = nondet_size();
    const uint16_t largest = any_block().size;
    const nona_block asked = any_block();
    const bool is_asked = nondet_bool();
    nona_part part;
    if (nona_block_cut(total, largest, is_asked ? &asked : NULL, &part) != NONA_BLOCK_OK) {
        CLAIM(is_asked && asked.number > 0 &&
                  (begin_of(asked) >= total || begin_of(asked) / largest > MAX_NUMBER),
              "it does not exist, and the first block always does");
        CLAIM(part.size == 0 && !part.has_block, "without a block there is nothing");
        return;
    }
    CLAIM(!is_asked || asked.number == 0 || part.size > 0, "there is something in it");
    CLAIM(part.has_block == (is_asked || total > largest), "it is cut only if it has to be");
    CLAIM(part.begin <= total && part.size <= total - part.begin, "it lies inside the body");
    if (!part.has_block) {
        REACHED("all of it at once");
        CLAIM(!is_asked && part.begin == 0 && part.size == total, "that is the whole body");
        return;
    }
    REACHED("a part");
    CLAIM(is_block(&part.block) && part.block.size <= largest &&
              (!is_asked || part.block.size <= asked.size),
          "it is no larger than either wants");
    CLAIM(part.begin == begin_of(part.block), "it says where it begins");
    CLAIM(!is_asked || part.begin == begin_of(asked), "that is where it was asked for");
    if (part.block.more) {
        CLAIM(part.size == part.block.size && part.size < total - part.begin,
              "it is full if more follows");
    } else {
        REACHED("the last part");
        CLAIM(part.size <= part.block.size && part.size == total - part.begin,
              "and else it goes to the end");
    }
}

/* The next one begins where this one ends. */
void step_after(void)
{
    const nona_block sent = any_block(), confirmed = any_block();
    nona_block next;
    if (nona_block_after(sent, confirmed, &next) == NONA_BLOCK_OK) {
        REACHED("the next one");
        CLAIM(is_block(&next) && confirmed.number == sent.number, "it follows");
        CLAIM(begin_of(next) == begin_of(sent) + sent.size, "without a gap");
        CLAIM(next.size <= sent.size && next.size <= confirmed.size, "in the size that is wanted");
    } else {
        CLAIM(next.number == 0 && next.size == 0, "or there is nothing");
    }
}

static nona_body body;

/* What holds for a body at any time. */
static bool is_body(void)
{
    return body.next <= body.limit && body.mark_size <= sizeof body.mark &&
           (body.has_mark || body.mark_size == 0);
}

/* One block, after any others. */
void step_body(void)
{
    nona_body_begin(&body, nondet_size());
    CLAIM(is_body() && !body.is_open, "it begins as one");
    body = (nona_body){.limit = nondet_size(),
                       .next = nondet_size(),
                       .is_open = nondet_bool(),
                       .has_mark = nondet_bool(),
                       .mark_size = nondet_byte()};
    for (size_t i = 0; i < sizeof body.mark; i++) {
        body.mark[i] = nondet_byte();
    }
    ASSUME(is_body());
    const nona_body before = body;
    const nona_block block = any_block();
    const bool has_block = nondet_bool(), has_mark = nondet_bool();
    const nona_bytes mark = any_bytes();
    const size_t size = nondet_size();
    size_t begin;
    bool is_complete;
    const nona_block_status status =
        nona_body_put(&body, has_block ? &block : NULL, has_mark ? &mark : NULL, size, &begin,
                      &is_complete);
    const bool counts = has_mark && mark.size <= 8;
    const bool is_full = !has_block || size == block.size || (size < block.size && !block.more);
    const bool is_first = !has_block || block.number == 0;
    const bool follows = before.is_open && begin_of(block) == before.next;
    CLAIM((status == NONA_BLOCK_PAYLOAD) == !is_full, "a block is full, but for the last one");
    CLAIM(status != NONA_BLOCK_INCOMPLETE || (is_full && !is_first), "the first one always fits");
    CLAIM(!is_full || is_first || follows || status == NONA_BLOCK_INCOMPLETE,
          "the others have to follow");
    if (status != NONA_BLOCK_OK) {
        REACHED("a block is refused");
        CLAIM(body.next == before.next && body.is_open == before.is_open &&
                  body.has_mark == before.has_mark && body.mark_size == before.mark_size,
              "that changes nothing");
        CLAIM(!is_complete && begin == 0, "and says nothing");
        return;
    }
    CLAIM(is_body(), "it stays one");
    CLAIM(begin <= body.limit && size <= body.limit - begin, "it has room");
    CLAIM(body.limit == before.limit && body.next == begin + size, "the next one comes after it");
    CLAIM(is_complete == !body.is_open && is_complete == (!has_block || !block.more),
          "it is complete, or more follows");
    CLAIM(body.has_mark == counts && body.mark_size == (counts ? mark.size : 0),
          "it has the mark of its last block");
    const size_t at = nondet_size();
    const bool is_in_mark = at < body.mark_size;
    CLAIM(!is_in_mark || body.mark[at] == mark.data[at], "byte for byte");
    if (begin > 0) {
        REACHED("a block in the middle");
        CLAIM(before.is_open && begin == before.next, "there is no gap in front of it");
        CLAIM(before.has_mark == body.has_mark && before.mark_size == body.mark_size,
              "it belongs to the same body");
        CLAIM(!is_in_mark || before.mark[at] == body.mark[at], "with the same mark");
    } else {
        REACHED("the first block");
    }
}

/* What one side cuts, the other side puts together, whatever the sizes that both want. */
void step_whole_body(void)
{
    const size_t total = nondet_size();
    const uint16_t largest = any_block().size;
    const nona_block asked = any_block();
    const bool is_asked = nondet_bool();
    nona_part part;
    ASSUME(nona_block_cut(total, largest, is_asked ? &asked : NULL, &part) == NONA_BLOCK_OK);
    /* All parts before this one have arrived. */
    body = (nona_body){.limit = total, .next = part.begin, .is_open = true};
    size_t begin;
    bool is_complete;
    CLAIM(nona_body_put(&body, part.has_block ? &part.block : NULL, NULL, part.size, &begin,
                        &is_complete) == NONA_BLOCK_OK,
          "every part is accepted");
    CLAIM(begin == part.begin, "it has its place");
    CLAIM(is_complete == (part.begin + part.size == total), "the last one makes it complete");
    if (!is_complete) {
        REACHED("another one follows");
        nona_block next;
        const nona_block_status status = nona_block_after(part.block, part.block, &next);
        CLAIM(status == NONA_BLOCK_OK || part.block.number == MAX_NUMBER, "there is a next one");
        CLAIM(status != NONA_BLOCK_OK || begin_of(next) == body.next, "and it fits");
    } else {
        REACHED("the body is complete");
    }
}

/* The codes of the table in section 2.8. */
void step_answer(void)
{
    const uint8_t status = nondet_byte();
    ASSUME(status > NONA_BLOCK_OK && status <= NONA_BLOCK_OTHER);
    const uint8_t code = nona_block_answer(status);
    REACHED("a refusal");
    CLAIM(code == (status == NONA_BLOCK_LENGTH       ? 0x82
                   : status == NONA_BLOCK_INCOMPLETE ? 0x88
                   : status == NONA_BLOCK_TOO_LARGE  ? 0x8d
                                                     : 0x80),
          "every refusal has its code");
}
