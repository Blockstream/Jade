#ifndef AMALGAMATED_BUILD
#include "cbor_rpc.h"
#include "jade_assert.h"
#include "utils/malloc_ext.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_core.h>

#define MAXLEN_METHOD 32

static const char* CBOR_RPC_TAG_METHOD = "method";
static const char* CBOR_RPC_TAG_ID = "id";
static const char* CBOR_RPC_TAG_SEQNUM = "seqnum";
static const char* CBOR_RPC_TAG_SEQLEN = "seqlen";
static const char* CBOR_RPC_TAG_RESULT = "result";
static const char* CBOR_RPC_TAG_ERROR = "error";
static const char* CBOR_RPC_TAG_CODE = "code";
static const char* CBOR_RPC_TAG_MESSAGE = "message";
static const char* CBOR_RPC_TAG_DATA = "data";

static const uint8_t CBOR_BINARY_MASK = 0b01000000;
static const uint8_t CBOR_TEXT_MASK = 0b01100000;
static const uint8_t CBOR_TYPE_MASK = 0b11100000;
static const uint8_t CBOR_LEN_MASK = 0b00011111;

bool rpc_untrusted_parser_init(const uint8_t* cbor, const size_t cbor_len, CborParser* parser, CborValue* result)
{
    return cbor_parser_init(cbor, cbor_len, 0, parser, result) == CborNoError && cbor_value_is_valid(result)
        && cbor_value_validate_basic(result) == CborNoError;
}

static bool rpc_get_data(const char* field, const CborValue* value, CborValue* result)
{
    JADE_ASSERT(field);

    if (!value) {
        return false;
    }
    if (!cbor_value_is_valid(value)) {
        return false;
    }
    if (!cbor_value_is_map(value)) {
        return false;
    }

    CborError cberr = cbor_value_map_find_value(value, field, result);
    if (cberr != CborNoError) {
        return false;
    }

    const CborType restype = cbor_value_get_type(result);

    if (restype == CborInvalidType) {
        return false;
    }

    if (!cbor_value_is_valid(result)) {
        return false;
    }
    return true;
}

static void rpc_get_string_len(const char* field, const CborValue* value, size_t* written)
{
    JADE_ASSERT(field);
    JADE_ASSERT(value);
    JADE_INIT_OUT_SIZE(written);

    CborValue result;
    const bool ok = rpc_get_data(field, value, &result);

    if (!ok || !cbor_value_is_text_string(&result)) {
        return;
    }

    size_t tmp_len = 0;
    CborError cberr;
    if (cbor_value_is_length_known(&result)) {
        cberr = cbor_value_get_string_length(&result, &tmp_len);
    } else {
        cberr = cbor_value_calculate_string_length(&result, &tmp_len);
    }

    if (cberr != CborNoError) {
        return;
    }

    *written = tmp_len;
}

bool rpc_message_valid(const CborValue* message)
{
    if (!message) {
        return false;
    }
    if (!cbor_value_is_valid(message)) {
        return false;
    }
    if (!cbor_value_is_map(message)) {
        return false;
    }

    size_t written = 0;
    rpc_get_string_len(CBOR_RPC_TAG_ID, message, &written);
    if (written == 0 || written > MAXLEN_ID) {
        return false;
    }
    return true;
}

bool rpc_method_valid(const CborValue* request)
{
    if (!request || !cbor_value_is_valid(request) || !cbor_value_is_map(request)) {
        return false;
    }

    size_t written = 0;
    rpc_get_string_len(CBOR_RPC_TAG_METHOD, request, &written);
    return written > 0 && written <= MAXLEN_METHOD;
}

bool rpc_request_valid(const CborValue* request) { return rpc_message_valid(request) && rpc_method_valid(request); }

static bool get_skip(const uint8_t lencode, size_t* skip_out)
{
    JADE_INIT_OUT_SIZE(skip_out);
    /**
     * lencode indicates the size of the following varint-like data-length field.
     * <24 - Just skip this byte (as it contains the length)
     *  24 - Next byte is uint8_t for payload length, so skip 2 bytes (this and next 1)
     *  25 - Next 2 bytes are uint16_t for payload length, so skip 3 bytes (this and next 2)
     *  26 - Next 4 byte are uint32_t for payload length, so skip 5 bytes (this and next 4)
     *  27 - Next 8 bytes are uint64_t payload length, so skip 9 bytes (this and next 8)
     **/
    if (lencode < 24) {
        *skip_out = 1;
    } else if (lencode == 24) {
        *skip_out = 2;
    } else if (lencode == 25) {
        *skip_out = 3;
    } else if (lencode == 26) {
        *skip_out = 5;
    } else if (lencode == 27) {
        *skip_out = 9;
    } else {
        return false; /* Indefinite/reserved/unknown length; treat as absent */
    }
    return true;
}

static void rpc_get_raw_type_ptr(const CborValue* value, const uint8_t** data, size_t* size, const uint8_t masktype)
{
    JADE_ASSERT(value);
    JADE_INIT_OUT_PPTR(data);
    JADE_INIT_OUT_SIZE(size);

    const uint8_t* next_byte = cbor_value_get_next_byte(value);
    const uint8_t typecode = *next_byte & CBOR_TYPE_MASK;
    if (typecode != masktype) {
        return;
    }

    const CborError cberr = cbor_value_get_string_length(value, size);
    if (cberr != CborNoError || !*size) {
        return;
    }

    const uint8_t lencode = *next_byte & CBOR_LEN_MASK;
    size_t bytes_to_skip = 0;
    if (!get_skip(lencode, &bytes_to_skip)) {
        *size = 0;
        return;
    }
    *data = next_byte + bytes_to_skip;

    // Belt-n-braces: declared length must fit in the remaining parser bytes
    const uint8_t* const end = value->parser ? value->parser->source.end : NULL;
    JADE_ASSERT(end && *data < end && *size <= (size_t)(end - *data));
}

void rpc_get_raw_bytes_ptr(const CborValue* value, const uint8_t** data, size_t* size)
{
    rpc_get_raw_type_ptr(value, data, size, CBOR_BINARY_MASK);
}

static void rpc_get_type_ptr(
    const char* field, const CborValue* value, const uint8_t** data, size_t* size, const uint8_t masktype)
{
    JADE_ASSERT(field);
    JADE_ASSERT(value);
    JADE_INIT_OUT_PPTR(data);
    JADE_INIT_OUT_SIZE(size);

    CborValue result;
    const CborError cberr = cbor_value_map_find_value(value, field, &result);
    if (cberr != CborNoError || cbor_value_get_type(&result) == CborInvalidType || !cbor_value_is_valid(&result)) {
        return;
    }

    rpc_get_raw_type_ptr(&result, data, size, masktype);
}

void rpc_get_bytes_ptr(const char* field, const CborValue* value, const uint8_t** data, size_t* size)
{
    rpc_get_type_ptr(field, value, data, size, CBOR_BINARY_MASK);
}

void rpc_get_bytes(const char* field, const size_t max, const CborValue* value, uint8_t* data, size_t* written)
{
    JADE_ASSERT(value);
    JADE_ASSERT(max > 0);
    JADE_ASSERT(data);
    JADE_INIT_OUT_SIZE(written);

    CborValue result;
    const bool ok = rpc_get_data(field, value, &result);

    if (!ok || !cbor_value_is_byte_string(&result)) {
        return;
    }

    size_t tmp_len = 0;

    CborError cberr;
    if (cbor_value_is_length_known(&result)) {
        cberr = cbor_value_get_string_length(&result, &tmp_len);
    } else {
        cberr = cbor_value_calculate_string_length(&result, &tmp_len);
    }

    if (cberr != CborNoError) {
        return;
    }

    if (!tmp_len || tmp_len > max) {
        return;
    }

    size_t local_written = max;

    cberr = cbor_value_copy_byte_string(&result, data, &local_written, NULL);
    JADE_ASSERT(cberr == CborNoError);
    JADE_ASSERT(local_written > 0);
    JADE_ASSERT(local_written <= max);
    *written = local_written;
}

bool rpc_get_n_bytes(const char* field, const CborValue* value, const size_t expected_size, uint8_t* data)
{
    JADE_ASSERT(expected_size);

    size_t written = 0;
    rpc_get_bytes(field, expected_size, value, data, &written);
    return written == expected_size;
}

void rpc_get_string_ptr(const char* field, const CborValue* value, const char** data, size_t* size)
{
    rpc_get_type_ptr(field, value, (const uint8_t**)data, size, CBOR_TEXT_MASK);
    if (*data) {
        JADE_ASSERT(!memchr(*data, '\0', *size)); // Disallow embedded NUL
    }
}

void rpc_get_string(const char* field, const size_t max, const CborValue* value, char* data, size_t* written)
{
    JADE_ASSERT(max > 0);
    JADE_ASSERT(data);
    JADE_INIT_OUT_SIZE(written);

    CborValue result;
    const bool ok = rpc_get_data(field, value, &result);

    if (!ok || !cbor_value_is_text_string(&result)) {
        return;
    }

    size_t tmp_len = 0;
    CborError cberr;
    if (cbor_value_is_length_known(&result)) {
        cberr = cbor_value_get_string_length(&result, &tmp_len);
    } else {
        cberr = cbor_value_calculate_string_length(&result, &tmp_len);
    }

    if (cberr != CborNoError) {
        return;
    }

    // If tmp_len == max, the cbor_value_copy_text_string() function skips writing a NULL terminator.
    // Simpler to always ensure there is space, then the returned string is always nul terminated.
    if (tmp_len >= max) {
        return;
    }

    size_t local_written = max;

    cberr = cbor_value_copy_text_string(&result, data, &local_written, NULL);
    JADE_ASSERT(cberr == CborNoError);
    JADE_ASSERT(local_written < max); // local_written does not include nul terminator
    JADE_ASSERT(data[local_written] == '\0');
    JADE_ASSERT(strlen(data) == local_written); // Disallow embedded NUL
    *written = local_written;
}

bool rpc_get_bool(const char* field, const CborValue* value, bool* res)
{
    JADE_ASSERT(value);
    JADE_ASSERT(res);
    CborValue result;
    return rpc_get_data(field, value, &result) && cbor_value_is_boolean(&result)
        && cbor_value_get_boolean(&result, res) == CborNoError;
}

bool rpc_get_bool_or(const char* field, const CborValue* value, const bool default_value)
{
    bool res = default_value;
    IGNORE_RESULT(rpc_get_bool(field, value, &res));
    return res;
}

bool rpc_get_uint64(const char* field, const CborValue* value, uint64_t* res)
{
    JADE_ASSERT(value);
    JADE_ASSERT(res);
    CborValue result;
    const bool ok = rpc_get_data(field, value, &result);

    if (!ok || !cbor_value_is_unsigned_integer(&result)) {
        return false;
    }
    const CborError cberr = cbor_value_get_uint64(&result, res);
    JADE_ASSERT(cberr == CborNoError);
    return true;
}

uint64_t rpc_get_uint64_or(const char* field, const CborValue* value, const uint64_t default_value)
{
    uint64_t res = default_value;
    IGNORE_RESULT(rpc_get_uint64(field, value, &res));
    return res;
}

bool rpc_get_uint32(const char* field, const CborValue* value, uint32_t* res)
{
    JADE_ASSERT(value && res);
    CborValue result;
    const bool ok = rpc_get_data(field, value, &result);

    if (!ok || !cbor_value_is_unsigned_integer(&result)) {
        return false;
    }
    uint64_t tmp = 0;
    const CborError cberr = cbor_value_get_uint64(&result, &tmp);
    JADE_ASSERT(cberr == CborNoError);
    if (tmp > UINT32_MAX) {
        return false;
    }
    *res = (uint32_t)tmp;
    return true;
}

uint32_t rpc_get_uint32_or(const char* field, const CborValue* value, const uint32_t default_value)
{
    uint32_t res = default_value;
    IGNORE_RESULT(rpc_get_uint32(field, value, &res));
    return res;
}

void rpc_get_method(const CborValue* value, const char** data, size_t* written)
{
    JADE_ASSERT(value);
    JADE_INIT_OUT_PPTR(data);
    JADE_INIT_OUT_SIZE(written);

    JADE_ASSERT(cbor_value_is_valid(value));
    JADE_ASSERT(cbor_value_is_map(value));
    rpc_get_string_ptr(CBOR_RPC_TAG_METHOD, value, data, written);
    JADE_ASSERT(*written <= MAXLEN_METHOD);
}

static bool rpc_key_equals(const CborValue* value, const char* key, const char* data)
{
    JADE_ASSERT(value);
    JADE_ASSERT(key);
    JADE_ASSERT(data);
    JADE_ASSERT(cbor_value_is_valid(value));
    JADE_ASSERT(cbor_value_is_map(value));

    CborValue result_value;
    CborError cberr = cbor_value_map_find_value(value, key, &result_value);
    JADE_ASSERT(cberr == CborNoError);

    const CborType restype = cbor_value_get_type(&result_value);

    JADE_ASSERT(restype != CborInvalidType);
    JADE_ASSERT(cbor_value_is_valid(&result_value));
    JADE_ASSERT(cbor_value_is_text_string(&result_value));

    bool result = false;
    cberr = cbor_value_text_string_equals(&result_value, data, &result);
    JADE_ASSERT(cberr == CborNoError);
    return result;
}

bool rpc_is_method(const CborValue* value, const char* method)
{
    return rpc_key_equals(value, CBOR_RPC_TAG_METHOD, method);
}

void rpc_get_id_ptr(const CborValue* value, const char** data, size_t* written)
{
    JADE_INIT_OUT_PPTR(data);
    JADE_INIT_OUT_SIZE(written);

    if (!value) {
        return;
    }
    rpc_get_string_ptr(CBOR_RPC_TAG_ID, value, data, written);
}

void rpc_get_id(const CborValue* value, char* data, const size_t datalen, size_t* written)
{
    JADE_ASSERT(data);
    JADE_ASSERT(datalen == MAXLEN_ID + 1);
    JADE_INIT_OUT_SIZE(written);

    if (!value) {
        return;
    }
    if (!cbor_value_is_valid(value)) {
        return;
    }
    if (!cbor_value_is_map(value)) {
        return;
    }

    rpc_get_string(CBOR_RPC_TAG_ID, datalen, value, data, written);
}

// Build response objects

static bool cbor_build_error_for(
    const char* id, int code, const char* message, const uint8_t* data, const size_t datalen, CborEncoder* container)
{
    JADE_ASSERT(id);
    JADE_ASSERT(strlen(id) <= MAXLEN_ID);
    JADE_ASSERT(container);

    CborEncoder root_map_encoder; // root (id, error)
    CborError cberr = cbor_encoder_create_map(container, &root_map_encoder, 2);
    JADE_ASSERT(cberr == CborNoError);
    add_string_to_map(&root_map_encoder, CBOR_RPC_TAG_ID, id);

    cberr = cbor_encode_text_stringz(&root_map_encoder, CBOR_RPC_TAG_ERROR);
    JADE_ASSERT(cberr == CborNoError);

    CborEncoder error_map_encoder; // error (code, message, ?data)
    cberr = cbor_encoder_create_map(&root_map_encoder, &error_map_encoder, data ? 3 : 2);
    JADE_ASSERT(cberr == CborNoError);

    add_int_to_map(&error_map_encoder, CBOR_RPC_TAG_CODE, code);
    add_string_to_map(&error_map_encoder, CBOR_RPC_TAG_MESSAGE, message);

    if (data) {
        cberr = cbor_encode_text_stringz(&error_map_encoder, CBOR_RPC_TAG_DATA);
        JADE_ASSERT(cberr == CborNoError);
        cberr = cbor_encode_byte_string(&error_map_encoder, (uint8_t*)data, datalen);
        if (cberr != CborNoError) {
            cberr = cbor_encoder_close_container(&root_map_encoder, &error_map_encoder);
            if (cberr == CborNoError) {
                cbor_encoder_close_container(container, &root_map_encoder);
            }
            return false;
        }
    }

    cberr = cbor_encoder_close_container(&root_map_encoder, &error_map_encoder);
    JADE_ASSERT(cberr == CborNoError);

    cberr = cbor_encoder_close_container(container, &root_map_encoder);
    JADE_ASSERT(cberr == CborNoError);

    return true;
}

bool cbor_print_error_for(const char* id, int code, const char* message, const uint8_t* data, const size_t datalen,
    uint8_t* buffer, const size_t buffer_len, size_t* towrite)
{
    CborEncoder root_encoder;
    cbor_encoder_init(&root_encoder, buffer, buffer_len, 0);
    const bool res = cbor_build_error_for(id, code, message, data, datalen, &root_encoder);
    if (res) {
        *towrite = cbor_encoder_get_buffer_size(&root_encoder, buffer);
    }
    return res;
}

// Some typed/checked getters for various nodes/data-types

bool rpc_has_field_data(const char* field, const CborValue* value)
{
    CborValue result;
    return rpc_get_data(field, value, &result) && !cbor_value_is_null(&result);
}

bool rpc_get_array(const char* field, const CborValue* value, CborValue* result, size_t* num_array_items)
{
    JADE_ASSERT(field);
    JADE_ASSERT(value);
    JADE_ASSERT(result);
    JADE_INIT_OUT_SIZE(num_array_items);
    if (!rpc_get_data(field, value, result) || !cbor_value_is_array(result)) {
        return false;
    }
    return cbor_value_get_array_length(result, num_array_items) == CborNoError;
}

bool rpc_get_map(const char* field, const CborValue* value, CborValue* result)
{
    JADE_ASSERT(field);
    JADE_ASSERT(value);
    JADE_ASSERT(result);
    return rpc_get_data(field, value, result) && cbor_value_is_map(result);
}

bool rpc_get_bip32_path(
    const char* field, const CborValue* value, uint32_t* path_ptr, const size_t max_path_len, size_t* written)
{
    JADE_ASSERT(field);
    JADE_ASSERT(value);

    CborValue result;
    return rpc_get_data(field, value, &result)
        && rpc_get_bip32_path_from_value(&result, path_ptr, max_path_len, written);
}

bool rpc_get_bip32_path_from_value(CborValue* value, uint32_t* path_ptr, const size_t max_path_len, size_t* written)
{
    JADE_ASSERT(value);
    JADE_ASSERT(path_ptr);
    JADE_ASSERT(max_path_len > 0);
    JADE_INIT_OUT_SIZE(written);

    if (!cbor_value_is_array(value)) {
        return false;
    }

    size_t num_array_items = 0;
    CborError cberr = cbor_value_get_array_length(value, &num_array_items);

    if (cberr != CborNoError || num_array_items > max_path_len) {
        return false;
    }

    CborValue arrayItem;
    cberr = cbor_value_enter_container(value, &arrayItem);
    if (cberr != CborNoError) {
        return false;
    }

    uint64_t tmp = 0;
    for (size_t counter = 0; counter < num_array_items; ++counter) {
        JADE_ASSERT(!cbor_value_at_end(&arrayItem));
        if (!cbor_value_is_unsigned_integer(&arrayItem)) {
            return false;
        }
        cberr = cbor_value_get_uint64(&arrayItem, &tmp);
        JADE_ASSERT(cberr == CborNoError);

        if (tmp > 0xFFFFFFFF) {
            return false;
        }
        path_ptr[counter] = (uint32_t)tmp;

        cberr = cbor_value_advance_fixed(&arrayItem);
        JADE_ASSERT(cberr == CborNoError);
    }

    JADE_ASSERT(cbor_value_at_end(&arrayItem));

    cberr = cbor_value_leave_container(value, &arrayItem);
    if (cberr != CborNoError) {
        return false;
    }
    *written = num_array_items;
    return true;
}

void rpc_init_cbor(CborEncoder* map_container, const char* id, size_t id_len)
{
    JADE_ASSERT(map_container);
    JADE_ASSERT(id);
    JADE_ASSERT(id_len);
    add_string_sized_to_map(map_container, CBOR_RPC_TAG_ID, id, id_len);
    const CborError cberr = cbor_encode_text_stringz(map_container, CBOR_RPC_TAG_RESULT);
    JADE_ASSERT(cberr == CborNoError);
}

void rpc_init_cbor_with_sequence(
    CborEncoder* map_container, const char* id, size_t id_len, const size_t seqnum, const size_t seqlen)
{
    JADE_ASSERT(map_container);
    JADE_ASSERT(id);
    JADE_ASSERT(id_len);
    JADE_ASSERT(seqnum <= seqlen);

    add_string_sized_to_map(map_container, CBOR_RPC_TAG_ID, id, id_len);
    add_uint_to_map(map_container, CBOR_RPC_TAG_SEQNUM, seqnum);
    add_uint_to_map(map_container, CBOR_RPC_TAG_SEQLEN, seqlen);

    const CborError cberr = cbor_encode_text_stringz(map_container, CBOR_RPC_TAG_RESULT);
    JADE_ASSERT(cberr == CborNoError);
}

void add_uint_to_map(CborEncoder* container, const char* name, const uint64_t value)
{
    JADE_ASSERT(container);
    JADE_ASSERT(name);
    CborError cberr = cbor_encode_text_stringz(container, name);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_uint(container, value);
    JADE_ASSERT(cberr == CborNoError);
}

void add_int_to_map(CborEncoder* container, const char* name, const int64_t value)
{
    JADE_ASSERT(container);
    JADE_ASSERT(name);
    CborError cberr = cbor_encode_text_stringz(container, name);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_int(container, value);
    JADE_ASSERT(cberr == CborNoError);
}

void add_string_to_map(CborEncoder* container, const char* name, const char* value)
{
    JADE_ASSERT(container);
    JADE_ASSERT(name);
    JADE_ASSERT(value);

    CborError cberr = cbor_encode_text_stringz(container, name);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_text_stringz(container, value);
    JADE_ASSERT(cberr == CborNoError);
}

void add_string_sized_to_map(CborEncoder* container, const char* name, const char* value, size_t len)
{
    JADE_ASSERT(container);
    JADE_ASSERT(name);
    JADE_ASSERT(value);
    JADE_ASSERT(len);

    CborError cberr = cbor_encode_text_stringz(container, name);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_text_string(container, value, len);
    JADE_ASSERT(cberr == CborNoError);
}

void add_string_array_to_map(CborEncoder* container, const char* name, const char** texts, const size_t len)
{
    JADE_ASSERT(name);
    JADE_ASSERT(container);
    JADE_ASSERT(texts);
    JADE_ASSERT(texts || !len);

    CborError cberr = cbor_encode_text_stringz(container, name);
    JADE_ASSERT(cberr == CborNoError);

    CborEncoder array_encoder;
    cberr = cbor_encoder_create_array(container, &array_encoder, len);
    JADE_ASSERT(cberr == CborNoError);

    for (size_t i = 0; i < len; ++i) {
        const char* value = texts[i];
        JADE_ASSERT(value);
        cberr = cbor_encode_text_stringz(&array_encoder, value);
        JADE_ASSERT(cberr == CborNoError);
    }

    cberr = cbor_encoder_close_container(container, &array_encoder);
    JADE_ASSERT(cberr == CborNoError);
}

void add_uint_array_to_map(CborEncoder* container, const char* name, const uint32_t* values, const size_t len)
{
    JADE_ASSERT(name);
    JADE_ASSERT(container);
    JADE_ASSERT(values || !len);

    CborError cberr = cbor_encode_text_stringz(container, name);
    JADE_ASSERT(cberr == CborNoError);

    CborEncoder elements_encoder;
    cberr = cbor_encoder_create_array(container, &elements_encoder, len);
    JADE_ASSERT(cberr == CborNoError);

    for (size_t i = 0; i < len; ++i) {
        cberr = cbor_encode_uint(&elements_encoder, values[i]);
        JADE_ASSERT(cberr == CborNoError);
    }

    cberr = cbor_encoder_close_container(container, &elements_encoder);
    JADE_ASSERT(cberr == CborNoError);
}

void add_bytes_to_map(CborEncoder* container, const char* name, const uint8_t* value, const size_t len)
{
    JADE_ASSERT(container);
    JADE_ASSERT(name);
    JADE_ASSERT(value || !len);

    CborError cberr = cbor_encode_text_stringz(container, name);
    JADE_ASSERT(cberr == CborNoError);
#ifdef CONFIG_LIBJADE
    // Prevent passing null to memcpy with len 0 in tinycbor
    const uint8_t dummy = 0;
    cberr = cbor_encode_byte_string(container, len ? value : &dummy, len);
#else
    cberr = cbor_encode_byte_string(container, value, len);
#endif
    JADE_ASSERT(cberr == CborNoError);
}

void add_boolean_to_map(CborEncoder* container, const char* name, const bool value)
{
    JADE_ASSERT(name);
    JADE_ASSERT(container);
    CborError cberr = cbor_encode_text_stringz(container, name);
    JADE_ASSERT(cberr == CborNoError);
    cberr = cbor_encode_boolean(container, value);
    JADE_ASSERT(cberr == CborNoError);
}
#endif // AMALGAMATED_BUILD
