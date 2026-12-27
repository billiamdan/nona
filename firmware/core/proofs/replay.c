/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The proof that no number is used twice, and that no request is carried out
 * twice or late: for every number, every message and every order of events,
 * restarts and losses of power included.
 *
 * It works by induction. holds() says what is true of a context at any time, and
 * of all messages that exist. Every function that begins with "step_" is a proof
 * of its own, for CBMC: it starts from anything for which holds() is true, lets one
 * thing happen, and shows that the promises are kept and that holds() is still
 * true. It is true at the first start. So it is true after any number of steps.
 *
 * What is proved is src/oscore.c as it is. Its neighbours are models, at the end
 * of this file. They do whatever the real ones can do, and more:
 *
 * - Cryptography: a message can be opened if a node has protected it, and only
 *   as what it was. Nobody else can make one.
 * - CoAP: a message contains any options. Whoever looks again finds the same.
 * - CBOR: whoever writes different values gets different bytes.
 *
 * The other node is honest and keeps the same rules. Everything between the two
 * belongs to an attacker, who keeps every message and delivers any of them, at
 * any time and as often as wanted. The caller does what nona/oscore.h asks for.
 */

#include <string.h>

#include "claims.h"
#include "nona/cbor.h"
#include "nona/oscore.h"

enum {
    KEY_LIMIT = 1 << 20,    /* messages that may be protected with one key */
    FAILURE_LIMIT = 1 << 14 /* messages since a start that may turn out not to be authentic */
};
/* What a number may be in RFC 8613. The other node may be another implementation. */
#define NUMBER_LIMIT (UINT64_C(1) << 40)

nona_oscore_context nondet_context(void);
nona_key nondet_key(void);

/* What somebody knows who sees everything */

struct node {
    uint64_t start;  /* the stored number with which it started last */
    uint64_t unused; /* all numbers that it has ever used are lower */
    uint64_t born;   /* the same of the other node, at the time of that start */
    bool challenged; /* it has sent a challenge since then */
};

static struct node mine, others;
static uint64_t storage; /* what this node finds after a restart */
static uint64_t done;    /* all requests that it has ever carried out have lower numbers */

/* An Echo value: a number if it is short, and otherwise something of an application. */
struct echo {
    bool is_short;
    uint64_t number;
};

/* A protected message, as far as it matters here. */
struct message {
    bool is_request;
    uint64_t asked; /* the number of the request to which it belongs; to itself if it is one */
    bool has_number;
    uint64_t number;
    struct echo echo;
};

/*
 * A node sends no short Echo value but the numbers of its starts, and that of the
 * last start only in a challenge.
 */
static bool can_be_from(const struct node *node, struct echo echo)
{
    return !echo.is_short || echo.number < node->start ||
           (echo.number == node->start && node->challenged);
}

/* What is true of every message that one node has ever protected for the other. */
static bool can_exist(struct message message, const struct node *from, const struct node *to)
{
    if (message.is_request) {
        /* It brings an Echo value back. If that is the last one, the request is new. */
        const bool proves_start = message.echo.is_short && message.echo.number == to->start;
        return message.has_number && message.asked == message.number &&
               message.number < from->unused && can_be_from(to, message.echo) &&
               (!proves_start || message.number >= to->born);
    }
    /* If the request is new, so is the answer. */
    return message.asked < to->unused && can_be_from(from, message.echo) &&
           (!message.has_number ||
            (message.number < from->unused &&
             (message.asked < to->start || message.number >= to->born)));
}

/* One message in each direction, any one of all that exist. */
static struct message from_me, from_other;

static nona_oscore_context context; /* the one of this node */

static struct echo short_echo(nona_bytes value);
static uint64_t number_in(const uint8_t *data, size_t size);

/*
 * What is true at any moment, also in the middle of a call. If the power fails, this
 * is what is left.
 */
static bool survives(void)
{
    const bool sending = mine.unused <= storage && mine.start <= storage && storage <= KEY_LIMIT &&
                         (!mine.challenged || mine.start < storage) && others.born <= mine.unused;
    const bool receiving = mine.born <= others.unused && done <= others.unused &&
                           others.unused <= NUMBER_LIMIT &&
                           /* Nothing was ever carried out before a number was stored. */
                           (done == 0 || storage > 0);
    return sending && receiving && can_exist(from_me, &mine, &others) &&
           can_exist(from_other, &others, &mine);
}

static bool is_id(const nona_oscore_id *id, const uint8_t *data, size_t size)
{
    return size == id->size && memcmp(data, id->bytes, size) == 0;
}

/* What does not change after a start. All zeros is a context that has been stopped. */
static bool is_complete(void)
{
    return context.sender_id.size <= NONA_OSCORE_MAX_ID_SIZE &&
           context.recipient_id.size <= NONA_OSCORE_MAX_ID_SIZE &&
           context.id_context_size <= NONA_OSCORE_MAX_ID_CONTEXT_SIZE &&
           !is_id(&context.sender_id, context.recipient_id.bytes, context.recipient_id.size);
}

/* What is true between two calls. */
static bool holds(void)
{
    const nona_oscore_numbers *numbers = &context.numbers;
    const nona_bytes echo = {context.echo, context.echo_size};
    const bool sending = numbers->start == mine.start && mine.start <= numbers->next &&
                         mine.unused <= numbers->next && numbers->next <= numbers->stored &&
                         numbers->stored <= storage && storage <= numbers->reserved &&
                         numbers->reserved <= KEY_LIMIT &&
                         (!mine.challenged || mine.start < numbers->stored);
    /*
     * What was carried out before the start has a lower number than all that was sent since,
     * and what was carried out since then has raised the lowest one.
     */
    const bool receiving =
        numbers->failures <= FAILURE_LIMIT && numbers->lowest <= NUMBER_LIMIT &&
        (mine.start == 0 ? done <= numbers->lowest
                         : mine.born <= numbers->fresh &&
                               (done <= numbers->lowest || done <= mine.born));
    return survives() && is_complete() && sending && receiving &&
           echo.size <= sizeof context.echo && can_be_from(&others, short_echo(echo));
}

/* What one step can make of a node, as far as the other one has to know. */
static bool can_become(const struct node *before, const struct node *after,
                       const struct node *other)
{
    const bool goes_on = after->start == before->start && after->born == before->born &&
                         after->unused >= before->unused &&
                         (after->challenged || !before->challenged);
    const bool starts_again = after->start >= before->unused && after->start >= before->start &&
                              (after->start > before->start || !before->challenged) &&
                              after->born == other->unused && after->unused == before->unused &&
                              !after->challenged;
    return goes_on || starts_again;
}

/* Anything to begin with */

static struct node any_node(void)
{
    return (struct node){nondet_uint64(), nondet_uint64(), nondet_uint64(), nondet_bool()};
}

static struct message any_message(void)
{
    return (struct message){
        .is_request = nondet_bool(),
        .asked = nondet_uint64(),
        .has_number = nondet_bool(),
        .number = nondet_uint64(),
        .echo = {nondet_bool(), nondet_uint64()},
    };
}

static struct node mine_before; /* the step */

/* Any past. */
static void begin_without_context(void)
{
    mine = any_node();
    others = any_node();
    storage = nondet_uint64();
    done = nondet_uint64();
    from_me = any_message();
    from_other = any_message();
    ASSUME(survives());
    mine_before = mine;
}

/* Any context, with any past that fits. */
static void begin(void)
{
    begin_without_context();
    context = nondet_context();
    context.aead = nondet_bool() ? NONA_AEAD_AES_CCM_16_64_128 : 0; /* or it has been stopped */
    context.has_id_context = nondet_bool();
    ASSUME(holds());
}

static void end(void)
{
    CLAIM(can_become(&mine_before, &mine, &others), "the other node can rely on this one");
    CLAIM(holds(), "what was true is still true");
}

/* What the models have seen */

/* What the reader finds in a message, wherever it is. */
struct content {
    const uint8_t *place;
    bool is_message;
    uint8_t code;
    size_t observes, oscores, echoes; /* how many options there are */
    nona_bytes observe, oscore, echo; /* and the value of the first one */
};

static struct {
    struct content contents[3];
    size_t places;
    unsigned sealed, opened;
    size_t size; /* of what was opened */
    struct message message; /* the one that was protected or opened */
    nona_bytes wiped;
} seen;

static struct content *any_content(const uint8_t *place)
{
    CLAIM(seen.places < 3, "there are not more messages than that in one step");
    struct content *content = &seen.contents[seen.places++];
    *content = (struct content){
        .place = place,
        .is_message = nondet_bool(),
        .code = nondet_byte(),
        .observes = nondet_size(),
        .oscores = nondet_size(),
        .echoes = nondet_size(),
        .observe = any_bytes(),
        .oscore = any_bytes(),
        .echo = any_bytes(),
    };
    return content;
}

static uint8_t arriving[1], leaving[1], outside[1]; /* the places; what is there does not matter */

/* Any message that comes in, or that an application wants to send. */
static nona_coap_message any_coap_message(void)
{
    struct content *content = any_content(arriving);
    content->is_message = true;
    nona_coap_message message;
    nona_coap_read((nona_bytes){arriving, nondet_size()}, &message);
    return message;
}

/* The buffer of the caller, of any size. */
static nona_buffer room;

static nona_buffer any_room(void)
{
    room = (nona_buffer){leaving, nondet_size()};
    return room;
}

/* The steps: starting */

static nona_oscore_parameters any_parameters(void)
{
    static nona_bytes id_context;
    id_context = any_bytes();
    return (nona_oscore_parameters){
        .aead = nondet_bool() ? NONA_AEAD_AES_CCM_16_64_128 : 0,
        .hash = NONA_HASH_SHA_256,
        .master_secret = any_bytes(),
        .master_salt = any_bytes(),
        .id_context = nondet_bool() ? &id_context : NULL,
        .sender_id = any_bytes(),
        .recipient_id = any_bytes(),
    };
}

/* A new key. The other node may have it already, and may have sent requests with it. */
void step_first_start(void)
{
    others = any_node();
    ASSUME(others.unused <= NUMBER_LIMIT && others.born == 0);
    mine = (struct node){.born = others.unused};
    storage = 0;
    done = 0;
    from_other = any_message();
    ASSUME(can_exist(from_other, &others, &mine));
    from_me = any_message();
    ASSUME(can_exist(from_me, &mine, &others));

    const nona_oscore_parameters parameters = any_parameters();
    if (nona_oscore_start(&context, &parameters, 0) == NONA_OSCORE_OK) {
        REACHED("a new context");
        CLAIM(holds(), "everything is true at the first start");
    }
}

/* The power failed at any moment. Only the storage is left. */
void step_restart(void)
{
    begin_without_context();
    const nona_oscore_parameters parameters = any_parameters();
    const nona_oscore_status status = nona_oscore_start(&context, &parameters, storage);
    if (status == NONA_OSCORE_OK) {
        REACHED("a restart");
        mine = (struct node){.start = storage, .unused = mine.unused, .born = others.unused};
        end();
    } else {
        CLAIM(context.aead == 0, "without a start there is no context");
    }
}

/* Whatever the other node does. That it does nothing else is the proof with changed roles. */
void step_other_node(void)
{
    begin();
    const struct node before = others;
    others = any_node();
    ASSUME(can_become(&before, &others, &mine) && others.unused <= NUMBER_LIMIT);
    REACHED("the other node goes on");
    end();
}

/* Storing */

void step_reserve(void)
{
    begin();
    const nona_oscore_numbers before = context.numbers;
    uint64_t number = 0;
    if (nona_oscore_reserve(&context, nondet_uint32(), &number) == NONA_OSCORE_OK) {
        REACHED("a number is reserved");
        CLAIM(number >= before.reserved, "the numbers to be stored never go down");
        CLAIM(number > before.next && number <= KEY_LIMIT, "there is something to use after it");
        CLAIM(number == context.numbers.reserved, "the context knows what it has said");
    }
    end();
}

/* A write arrives in the storage. It can also be lost: then this step never happens. */
void step_write(void)
{
    begin();
    const uint64_t before = storage;
    storage = nondet_uint64();
    ASSUME(storage >= before && storage <= context.numbers.reserved);
    REACHED("a write arrives");
    end();
}

/* The caller says that a number is stored, maybe late. */
void step_stored(void)
{
    begin();
    const uint64_t number = nondet_uint64();
    ASSUME(number <= storage);
    nona_oscore_stored(&context, number);
    REACHED("a number is known to be stored");
    CLAIM(context.aead == 0 || context.numbers.stored >= number, "it can be used");
    end();
}

/* Whoever asks for some numbers is told whether they can be used. */
void step_has_numbers(void)
{
    begin();
    const uint32_t count = nondet_uint32();
    const nona_oscore_status status = nona_oscore_has_numbers(&context, count);
    const uint64_t end = context.numbers.next + count;
    if (status == NONA_OSCORE_OK) {
        REACHED("there are so many");
        CLAIM(end <= storage && end <= KEY_LIMIT, "a higher number is in the storage");
    } else if (context.aead != 0) {
        REACHED("there are fewer");
        CLAIM(end > context.numbers.stored, "they are not stored yet");
        CLAIM((status == NONA_OSCORE_WORN_OUT) == (end > KEY_LIMIT), "or the key has none left");
    }
}

/* How much of what a key can bear is used up (section 1.7). */
void step_wear(void)
{
    begin();
    const nona_oscore_numbers *numbers = &context.numbers;
    const bool is_half_worn = nona_oscore_is_half_worn(&context);
    const bool is_worn_out = nona_oscore_is_worn_out(&context);
    if (context.aead == 0) {
        CLAIM(!is_half_worn && !is_worn_out, "without a key there is nothing to use up");
        return;
    }
    CLAIM(is_half_worn == (numbers->next >= KEY_LIMIT / 2 ||
                           numbers->failures >= FAILURE_LIMIT / 2),
          "half of its numbers, or half of the messages that may fail");
    CLAIM(is_worn_out == (numbers->next >= KEY_LIMIT || numbers->failures >= FAILURE_LIMIT),
          "or all of them");
    if (is_worn_out) {
        REACHED("a key that is worn out");
        CLAIM(is_half_worn, "that comes later");
    }
}

/* Sending. The model of the cryptography makes the claims about the numbers. */

static void sent(nona_oscore_status status, const nona_oscore_numbers *before)
{
    CLAIM(context.numbers.next == before->next + seen.sealed, "a message uses up one number");
    CLAIM(status != NONA_OSCORE_OK || (seen.sealed == 1 && context.aead != 0),
          "nothing goes out unprotected");
    CLAIM(status != NONA_OSCORE_NO_SPACE || seen.sealed == 0, "the call can be repeated");
    end();
}

void step_protect_request(void)
{
    begin();
    const nona_oscore_numbers before = context.numbers;
    any_coap_message();
    const nona_coap_options outer = {{outside, nondet_size()}, 0};
    nona_coap_message result;
    nona_oscore_exchange exchange = {0};
    const nona_oscore_status status =
        nona_oscore_protect_request(&context, (nona_bytes){arriving, nondet_size()}, outer,
                                    any_room(), &result, &exchange);
    if (status == NONA_OSCORE_OK) {
        REACHED("a request goes out");
        CLAIM(seen.message.is_request, "it is a request");
        CLAIM(nona_oscore_is_open(&exchange) && exchange.number == seen.message.number,
              "the answer has to belong to it");
        CLAIM(seen.contents[0].observes <= 1, "it says at most once whether it wants to follow");
    } else {
        CLAIM(!nona_oscore_is_open(&exchange), "there is nothing to wait for");
    }
    sent(status, &before);
}

static nona_oscore_origin any_origin(void)
{
    const nona_oscore_origin origin = {nondet_uint64(), nondet_bool(), nondet_bool(),
                                       nondet_bool()};
    ASSUME((!origin.accepted && !origin.unproven) || origin.number < others.unused);
    return origin;
}

void step_protect_response(void)
{
    begin();
    const nona_oscore_numbers before = context.numbers;
    const nona_oscore_origin origin = any_origin();
    any_coap_message();
    nona_coap_message result;
    const nona_oscore_status status = nona_oscore_protect_response(
        &context, &origin, (nona_bytes){arriving, nondet_size()}, any_room(), &result);
    if (status == NONA_OSCORE_OK) {
        REACHED("an answer goes out");
        CLAIM(!seen.message.is_request && seen.message.asked == origin.number && origin.accepted,
              "it belongs to a request that was accepted");
        CLAIM(!seen.message.echo.is_short, "no application can prove a start");
        const struct content *content = &seen.contents[0];
        CLAIM(content->observes == 0 ||
                  (origin.follows && content->observes == 1 && content->observe.size == 0),
              "a notification is for whoever has asked to follow, and says so once");
    }
    sent(status, &before);
}

void step_challenge(void)
{
    begin();
    const nona_oscore_numbers before = context.numbers;
    const nona_oscore_origin origin = any_origin();
    nona_coap_message result;
    const nona_oscore_status status =
        nona_oscore_challenge(&context, &origin, any_room(), &result);
    if (status == NONA_OSCORE_OK) {
        REACHED("a challenge goes out");
        CLAIM(!seen.message.is_request && seen.message.asked == origin.number && origin.unproven,
              "it belongs to a request that is unproven");
        CLAIM(mine.start == 0 ||
                  (seen.message.echo.is_short && seen.message.echo.number == mine.start),
              "it asks for the last start");
    }
    sent(status, &before);
}

/* Receiving */

/* The number that a message states, if it has the right form. */
static uint64_t stated_number(void)
{
    const nona_bytes value = seen.contents[0].oscore;
    const size_t size = value.size > 0 ? value.data[0] & 7 : 0;
    return size <= 5 && value.size > size ? number_in(value.data + 1, size) : 0;
}

static void received(nona_oscore_status status, const nona_oscore_numbers *before,
                     const nona_coap_message *result)
{
    const nona_oscore_numbers *numbers = &context.numbers;
    CLAIM(numbers->start == before->start && numbers->reserved == before->reserved &&
              numbers->stored == before->stored && numbers->next == before->next,
          "it uses up no number of this node");
    CLAIM(numbers->failures == before->failures + (status == NONA_OSCORE_NOT_AUTHENTIC),
          "what is not authentic is counted, and nothing else");
    CLAIM(numbers->lowest >= before->lowest, "the numbers of requests only rise");
    CLAIM((status == NONA_OSCORE_OK) <= seen.opened, "nothing is accepted without being opened");
    CLAIM(seen.opened == 0 || (seen.contents[0].oscores > 0 && context.aead != 0),
          "and nothing is opened that is not protected, or without a key");
    if (status != NONA_OSCORE_OK) {
        CLAIM(result->options.left.size == 0 && result->payload.size == 0,
              "what is refused is not given out");
        CLAIM(seen.opened == 0 || (seen.wiped.data == leaving && seen.wiped.size == seen.size),
              "and wiped");
    }
    end();
}

void step_verify_request(void)
{
    begin();
    const nona_oscore_numbers before = context.numbers;
    const nona_coap_message message = any_coap_message();
    nona_coap_message result;
    nona_oscore_origin origin = {0};
    const nona_oscore_status status =
        nona_oscore_verify_request(&context, message, any_room(), &result, &origin);
    CLAIM((status != NONA_OSCORE_OK && status != NONA_OSCORE_UNPROVEN) || message.payload.size > 8,
          "what is opened is longer than its tag");

    if (status == NONA_OSCORE_OK) {
        REACHED("a request is carried out");
        CLAIM(seen.message.is_request && seen.message.number == origin.number,
              "its number is authentic");
        CLAIM(origin.number >= done, "it has not been carried out before");
        CLAIM(mine.start == 0 || origin.number >= mine.born, "it was sent since the start");
        CLAIM(origin.accepted && !origin.unproven, "it can be answered");
        CLAIM(before.next < before.stored, "and there is a number for that");
        done = origin.number + 1;
    } else if (status == NONA_OSCORE_UNPROVEN) {
        REACHED("a request is unproven");
        CLAIM(seen.message.is_request && seen.message.number == origin.number,
              "its number is authentic");
        CLAIM(origin.number < before.fresh && origin.unproven && !origin.accepted,
              "it can be challenged");
        CLAIM(before.next < before.stored, "and there is a number for that");
    } else {
        CLAIM(!origin.accepted && !origin.unproven, "what is refused gets no answer");
        CLAIM((status != NONA_OSCORE_STORE_FIRST && status != NONA_OSCORE_WORN_OUT) ||
                  stated_number() >= before.lowest,
              "a copy is refused as one, also without numbers");
        CLAIM(status == NONA_OSCORE_BAD_CONTENT || (context.numbers.lowest == before.lowest),
              "what is refused uses up no number");
        CLAIM(context.numbers.fresh == before.fresh, "what is refused proves nothing");
    }
    received(status, &before, &result);
}

/* Whoever asks for whom a request is gets the same answer as whoever opens it. */
void step_is_stated_in(void)
{
    begin();
    /* Such a node opens nothing any more, so only the first three checks are left. */
    context.numbers.failures = FAILURE_LIMIT;
    const nona_coap_message message = any_coap_message();
    const bool is_mine = nona_oscore_is_stated_in(&context, message);
    nona_coap_message result;
    nona_oscore_origin origin = {0};
    const nona_oscore_status status =
        nona_oscore_verify_request(&context, message, any_room(), &result, &origin);
    if (is_mine) {
        REACHED("a request for this node");
        CLAIM(status == NONA_OSCORE_TOO_LONG || status == NONA_OSCORE_NOT_NEW ||
                  status == NONA_OSCORE_WORN_OUT,
              "it passes the first three checks");
    } else {
        REACHED("a message for somebody else");
        CLAIM(status == NONA_OSCORE_NOT_PROTECTED || status == NONA_OSCORE_MALFORMED ||
                  status == NONA_OSCORE_UNKNOWN_CONTEXT ||
                  (status == NONA_OSCORE_FAILED && nona_aead_facts_of(context.aead) == NULL),
              "it fails one of them, or this node has no key");
    }
}

void step_verify_response(void)
{
    begin();
    const nona_oscore_numbers before = context.numbers;
    const nona_coap_message message = any_coap_message();
    nona_oscore_exchange exchange = {nondet_uint64(), nondet_uint64(), nondet_bool()};
    ASSUME(!nona_oscore_is_open(&exchange) || exchange.number < mine.unused);
    const nona_oscore_exchange exchange_before = exchange;
    const bool is_older = nona_oscore_is_older(&exchange, message);
    nona_coap_message result;
    const nona_oscore_status status =
        nona_oscore_verify_response(&context, &exchange, message, any_room(), &result);

    CLAIM(exchange.number == exchange_before.number, "it waits for the same answer");
    if (status == NONA_OSCORE_OK) {
        REACHED("an answer is accepted");
        CLAIM(nona_oscore_is_open(&exchange_before), "it was waited for");
        CLAIM(!seen.message.is_request && seen.message.asked == exchange.number,
              "it belongs to the request");
        CLAIM(!nona_oscore_is_open(&exchange) ||
                  (exchange.follows && exchange.latest > exchange_before.latest),
              "if another one may follow, it has to be newer");
        CLAIM(is_older, "it is newer than all before it");
        CLAIM(!nona_oscore_is_open(&exchange) || !seen.message.has_number ||
                  !nona_oscore_is_older(&exchange, message),
              "but not newer than itself");
    } else {
        CLAIM(exchange.latest == exchange_before.latest, "what is refused changes nothing");
        CLAIM(context.numbers.fresh == before.fresh, "and proves nothing");
    }
    if (!is_older) {
        REACHED("a message from before the last one");
        CLAIM(status == NONA_OSCORE_NOT_NEW || status == NONA_OSCORE_NOT_PROTECTED ||
                  status == NONA_OSCORE_MALFORMED || status == NONA_OSCORE_UNKNOWN_CONTEXT ||
                  status == NONA_OSCORE_TOO_LONG || status == NONA_OSCORE_FAILED,
              "it is not even opened");
    }
    CLAIM(context.numbers.lowest == before.lowest, "an answer makes no request too old");
    received(status, &before, &result);
}

/* The model of the cryptography */

static uint64_t number_in(const uint8_t *data, size_t size)
{
    uint64_t number = 0;
    for (size_t i = 0; i < size; i++) {
        number = number << 8 | data[i];
    }
    return number;
}

/* A value with a zero in front is not the number of a start: that is in its shortest form. */
static struct echo short_echo(nona_bytes value)
{
    if (value.size == 0 || value.size >= NONA_OSCORE_MIN_ECHO_SIZE || value.data[0] == 0) {
        return (struct echo){false, 0};
    }
    return (struct echo){true, number_in(value.data, value.size)};
}

/* Which of the two nodes has this ID. */
static bool is_mine(const uint8_t *data, size_t size)
{
    const bool of_mine = is_id(&context.sender_id, data, size);
    CLAIM(of_mine || is_id(&context.recipient_id, data, size), "there are only two nodes");
    return of_mine;
}

/* The nonce is taken apart as RFC 8613, section 5.2, puts it together. */
static bool name_in_nonce(nona_bytes nonce, uint64_t *number)
{
    CLAIM(nonce.size == NONA_AEAD_MAX_NONCE_SIZE, "the nonce has its size");
    uint8_t plain[NONA_AEAD_MAX_NONCE_SIZE];
    for (size_t i = 0; i < sizeof plain; i++) {
        plain[i] = nonce.data[i] ^ context.common_iv[i];
    }
    const size_t size = plain[0];
    CLAIM(size <= NONA_OSCORE_MAX_ID_SIZE, "it begins with the size of the ID");
    *number = number_in(plain + 8, 5);
    return is_mine(plain + 8 - size, size);
}

/* The byte strings in what is authenticated: first the ID and the number of the request. */
static struct {
    uint8_t bytes[2][8];
    size_t sizes[2];
    unsigned count;
} strings;

static bool name_in_associated(uint64_t *number)
{
    CLAIM(strings.count == 5, "nothing else is authenticated");
    CLAIM(strings.sizes[1] >= 1 && strings.sizes[1] <= 5, "the number has at most five bytes");
    *number = number_in(strings.bytes[1], strings.sizes[1]);
    return is_mine(strings.bytes[0], strings.sizes[0]);
}

static struct content *content_at(const uint8_t *place)
{
    for (size_t i = 0; i < seen.places; i++) {
        if (seen.contents[i].place == place) {
            return &seen.contents[i];
        }
    }
    CLAIM(false, "every message that is read has been there before");
    return &seen.contents[0];
}

static struct echo echo_at(const uint8_t *place)
{
    const struct content *content = content_at(place);
    return content->echoes > 0 ? short_echo(content->echo) : (struct echo){false, 0};
}

bool nona_crypto_seal(nona_aead aead, nona_key key, nona_bytes nonce, nona_bytes associated,
                      nona_bytes plaintext, nona_buffer sealed)
{
    (void)associated;
    struct message message = {.has_number = true, .echo = echo_at(plaintext.data)};
    CLAIM(aead == context.aead && key == context.protecting, "the key is the right one");
    CLAIM(sealed.size == plaintext.size + 8, "there is room for the tag");
    CLAIM(seen.sealed == 0, "one call protects one message");
    CLAIM(name_in_nonce(nonce, &message.number), "a node protects in its own name");
    message.is_request = name_in_associated(&message.asked);

    CLAIM(message.number >= mine.unused, "no number is used twice");
    CLAIM(message.number < storage, "a higher number is in the storage before");
    CLAIM(message.number < KEY_LIMIT, "the key is not worn out");
    CLAIM(!message.is_request || context.numbers.failures < FAILURE_LIMIT,
          "whoever asks can hear the answer");
    mine.unused = message.number + 1;
    if (!message.is_request && message.echo.is_short && message.echo.number == mine.start) {
        mine.challenged = true;
    }
    CLAIM(can_exist(message, &mine, &others), "the other node can rely on every message");
    CLAIM(survives(), "the power may fail now");
    seen.sealed++;
    seen.message = message;
    return nondet_bool();
}

nona_open_result nona_crypto_open(nona_aead aead, nona_key key, nona_bytes nonce,
                                  nona_bytes associated, nona_bytes sealed, nona_buffer plaintext)
{
    (void)associated;
    CLAIM(aead == context.aead && key == context.opening, "the key is the right one");
    CLAIM(sealed.size > 8 && plaintext.size == sealed.size - 8, "the tag is taken off");
    CLAIM(plaintext.data == room.data && plaintext.size <= room.size, "there is room for it");
    CLAIM(seen.opened == 0, "one call opens one message");
    CLAIM(context.numbers.failures < FAILURE_LIMIT, "not too many were forged since the start");
    CLAIM(context.numbers.stored > mine.start, "every start has cost numbers before");
    struct message message = {0};
    const bool is_mine_in_nonce = name_in_nonce(nonce, &message.number);
    message.is_request = !name_in_associated(&message.asked);
    message.has_number = !is_mine_in_nonce;
    if (nondet_bool()) {
        return nondet_bool() ? NONA_NOT_AUTHENTIC : NONA_OPEN_FAILED;
    }

    /* It is authentic. So the other node has protected it, with this nonce and for this request. */
    any_content(plaintext.data);
    message.echo = echo_at(plaintext.data);
    ASSUME(message.has_number || message.number == message.asked);
    ASSUME(can_exist(message, &others, &mine));
    seen.opened++;
    seen.size = plaintext.size;
    seen.message = message;
    return NONA_OPENED;
}

void nona_crypto_wipe(void *memory, size_t size)
{
    if (memory == &context) {
        context = (nona_oscore_context){0};
    }
    if (memory == leaving) {
        seen.wiped = (nona_bytes){memory, size};
    }
}

bool nona_crypto_derive_key(nona_hash hash, nona_bytes salt, nona_bytes secret, nona_bytes info,
                            nona_aead aead, nona_key_use use, nona_key *key)
{
    (void)hash, (void)salt, (void)secret, (void)info, (void)aead, (void)use;
    *key = nondet_key();
    return nondet_bool();
}

bool nona_crypto_derive_bytes(nona_hash hash, nona_bytes salt, nona_bytes secret, nona_bytes info,
                              nona_buffer output)
{
    (void)hash, (void)salt, (void)secret, (void)info;
    for (size_t i = 0; i < output.size; i++) {
        output.data[i] = nondet_byte();
    }
    return nondet_bool();
}

void nona_crypto_destroy(nona_key key)
{
    (void)key;
}

/* The model of CoAP */

nona_coap_status nona_coap_read(nona_bytes encoded, nona_coap_message *message)
{
    const struct content *content = content_at(encoded.data);
    *message = (nona_coap_message){0};
    if (!content->is_message) {
        return NONA_COAP_TRUNCATED;
    }
    *message = (nona_coap_message){
        .encoded = encoded,
        .code = content->code,
        .options = {{content->place, nondet_size()}, 0},
        .payload = any_bytes(),
    };
    return NONA_COAP_OK;
}

/* All that is used of an option in a row is its number. More than three do not matter. */
bool nona_coap_next(nona_coap_options *options, nona_coap_option *option)
{
    if (options->left.size == 0 || options->number >= 3) {
        return false;
    }
    options->left.size--;
    options->number++;
    *option = (nona_coap_option){nondet_uint16(), any_bytes()};
    return true;
}

size_t nona_coap_find(nona_coap_options options, uint16_t number, nona_bytes *value)
{
    const struct content *content = content_at(options.left.data);
    const size_t count = number == NONA_COAP_OBSERVE  ? content->observes
                         : number == NONA_COAP_OSCORE ? content->oscores
                                                      : content->echoes;
    CLAIM(number == NONA_COAP_OBSERVE || number == NONA_COAP_OSCORE || number == NONA_COAP_ECHO,
          "no other option matters");
    if (count > 0) {
        *value = number == NONA_COAP_OBSERVE  ? content->observe
                 : number == NONA_COAP_OSCORE ? content->oscore
                                              : content->echo;
    }
    return count;
}

bool nona_coap_is_request(uint8_t code)
{
    return code >= 1 && code <= 31;
}

bool nona_coap_is_response(uint8_t code)
{
    return code >> 5 == 2 || code >> 5 == 4 || code >> 5 == 5;
}

/* All that a writer has to know here. */
enum { IT_FITS = 1, NO_SPACE = 2 };

void nona_coap_begin(nona_coap_writer *writer, nona_buffer buffer, uint8_t code)
{
    *writer = (nona_coap_writer){.buffer = buffer, .size = IT_FITS};
    struct content *content = any_content(buffer.data);
    content->is_message = true;
    content->code = code;
    content->observes = content->oscores = content->echoes = 0;
}

void nona_coap_put_option(nona_coap_writer *writer, uint16_t number, nona_bytes value)
{
    struct content *content = content_at(writer->buffer.data);
    if (number == NONA_COAP_ECHO && content->echoes++ == 0) {
        content->echo = value;
    }
}

uint8_t *nona_coap_put_payload_space(nona_coap_writer *writer, size_t size)
{
    CLAIM(size > 0, "there is a payload");
    writer->size = nondet_bool() ? IT_FITS : NO_SPACE;
    return writer->size == IT_FITS ? writer->buffer.data : NULL;
}

nona_coap_status nona_coap_finish(const nona_coap_writer *writer, nona_coap_message *message)
{
    *message = (nona_coap_message){0};
    if (writer->size == NO_SPACE) {
        return NONA_COAP_NO_SPACE;
    }
    if (nondet_bool()) {
        return NONA_COAP_IMPOSSIBLE;
    }
    return nona_coap_read((nona_bytes){writer->buffer.data, nondet_size()}, message);
}

/* The model of CBOR */

void nona_cbor_begin(nona_cbor_writer *writer, uint8_t *buffer, size_t capacity)
{
    *writer = (nona_cbor_writer){.data = buffer, .capacity = capacity, .size = 1};
}

void nona_cbor_put_bytes(nona_cbor_writer *writer, const uint8_t *content, size_t size)
{
    (void)writer;
    if (strings.count < 2) {
        for (size_t i = 0; i < size && i < 8; i++) {
            strings.bytes[strings.count][i] = content[i];
        }
        strings.sizes[strings.count] = size;
    }
    strings.count++;
}

void nona_cbor_put_text(nona_cbor_writer *writer, const char *content, size_t size)
{
    (void)writer, (void)content, (void)size;
}

void nona_cbor_put_int(nona_cbor_writer *writer, int64_t value)
{
    (void)writer, (void)value;
}

void nona_cbor_put_array(nona_cbor_writer *writer, size_t items)
{
    (void)writer, (void)items;
}

void nona_cbor_put_null(nona_cbor_writer *writer)
{
    (void)writer;
}

nona_cbor_status nona_cbor_finish(const nona_cbor_writer *writer, nona_cbor_item *item)
{
    *item = (nona_cbor_item){writer->data, writer->size};
    return NONA_CBOR_OK;
}
