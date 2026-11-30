#ifndef UTILS_CBOR_RPC_H_
#define UTILS_CBOR_RPC_H_

#include "../jade_assert.h"
#include <cbor.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <wally_bip32.h>
#include <wally_crypto.h>
#include <wally_elements.h>

// RPC error codes
#define CBOR_RPC_INVALID_REQUEST -32600
#define CBOR_RPC_UNKNOWN_METHOD -32601
#define CBOR_RPC_BAD_PARAMETERS -32602
#define CBOR_RPC_INTERNAL_ERROR -32603

// Implementation specific error codes: -32000 to -32099
#define CBOR_RPC_USER_CANCELLED -32000
#define CBOR_RPC_PROTOCOL_ERROR -32001
#define CBOR_RPC_HW_LOCKED -32002
#define CBOR_RPC_NETWORK_MISMATCH -32003

#define CBOR_RPC_TAG_PARAMS "params"
#define MAXLEN_ID 16

// Maximum expected/supported bip32 path length
// Plenty for green wallets, bip44 etc. with plenty to spare.
#define MAX_PATH_LEN 16

// Initialize a parser for untrusted cbor input
WARN_UNUSED_RESULT bool rpc_untrusted_parser_init(
    const uint8_t* cbor, size_t cbor_len, CborParser* parser, CborValue* result);

WARN_UNUSED_RESULT bool cbor_print_error_for(const char* id, int code, const char* message, const uint8_t* data,
    size_t datalen, uint8_t* buffer, size_t buffer_len, size_t* towrite);

// Parse input
bool rpc_message_valid(const CborValue* message);
bool rpc_method_valid(const CborValue* request);
bool rpc_request_valid(const CborValue* request);
void rpc_get_id(const CborValue* value, char* data, size_t datalen, size_t* written);
void rpc_get_id_ptr(const CborValue* value, const char** data, size_t* written);
void rpc_get_method(const CborValue* value, const char** data, size_t* written);
bool rpc_is_method(const CborValue* value, const char* method);

// Typed/checked getters for various nodes/data-types.
// _or() variants accept and return a default value if the field is not present.
bool rpc_has_field_data(const char* field, const CborValue* value);
void rpc_get_string_ptr(const char* field, const CborValue* value, const char** data, size_t* size);
void rpc_get_string(const char* field, size_t max, const CborValue* value, char* data, size_t* written);
void rpc_get_raw_bytes_ptr(const CborValue* value, const uint8_t** data, size_t* size);
void rpc_get_bytes_ptr(const char* field, const CborValue* value, const uint8_t** data, size_t* size);
void rpc_get_bytes(const char* field, size_t max, const CborValue* value, uint8_t* data, size_t* written);

WARN_UNUSED_RESULT bool rpc_get_n_bytes(const char* field, const CborValue* value, size_t expected_size, uint8_t* data);
WARN_UNUSED_RESULT bool rpc_get_uint32(const char* field, const CborValue* value, uint32_t* res);
WARN_UNUSED_RESULT uint32_t rpc_get_uint32_or(const char* field, const CborValue* value, uint32_t default_value);
WARN_UNUSED_RESULT bool rpc_get_uint64(const char* field, const CborValue* value, uint64_t* res);
WARN_UNUSED_RESULT uint64_t rpc_get_uint64_or(const char* field, const CborValue* value, uint64_t default_value);
WARN_UNUSED_RESULT bool rpc_get_bool(const char* field, const CborValue* value, bool* res);
WARN_UNUSED_RESULT bool rpc_get_bool_or(const char* field, const CborValue* value, bool default_value);

WARN_UNUSED_RESULT bool rpc_get_bip32_path(
    const char* field, const CborValue* value, uint32_t* path_ptr, size_t max_path_len, size_t* written);
WARN_UNUSED_RESULT bool rpc_get_bip32_path_from_value(
    CborValue* value, uint32_t* path_ptr, size_t max_path_len, size_t* written);

WARN_UNUSED_RESULT bool rpc_get_array(
    const char* field, const CborValue* value, CborValue* result, size_t* num_array_items);
WARN_UNUSED_RESULT bool rpc_get_map(const char* field, const CborValue* value, CborValue* result);

// Build response objects
void rpc_init_cbor(CborEncoder* container, const char* id, size_t id_len);
void rpc_init_cbor_with_sequence(
    CborEncoder* map_container, const char* id, size_t id_len, size_t seqnum, size_t seqlen);

void add_int_to_map(CborEncoder* container, const char* name, int64_t value);
void add_uint_to_map(CborEncoder* container, const char* name, uint64_t value);
void add_string_to_map(CborEncoder* container, const char* name, const char* value);
void add_string_sized_to_map(CborEncoder* container, const char* name, const char* value, size_t len);
void add_string_array_to_map(CborEncoder* container, const char* name, const char** texts, size_t len);
void add_uint_array_to_map(CborEncoder* container, const char* name, const uint32_t* values, size_t len);
void add_bytes_to_map(CborEncoder* container, const char* name, const uint8_t* value, size_t len);
void add_boolean_to_map(CborEncoder* container, const char* name, bool value);
#endif /* UTILS_CBOR_RPC_H_ */
