/* Internal symbol-prefix map used only while compiling libanomaly_argon2.
 * Not installed in the public include/ directory so generic names like
 * `initialize` and `finalize` do not leak into consumer translation units.
 */
#ifndef ANOMALY_ARGON2_INTERNAL_PREFIX_H
#define ANOMALY_ARGON2_INTERNAL_PREFIX_H

#include "anomaly_argon2_prefix.h"

/* src/core.h & src/core.c */
#define FLAG_clear_internal_memory anomaly_argon2_FLAG_clear_internal_memory
#define init_block_value           anomaly_argon2_init_block_value
#define copy_block                 anomaly_argon2_copy_block
#define xor_block                  anomaly_argon2_xor_block
#define allocate_memory            anomaly_argon2_allocate_memory
#define free_memory                anomaly_argon2_free_memory
#define secure_wipe_memory         anomaly_argon2_secure_wipe_memory
#define clear_internal_memory      anomaly_argon2_clear_internal_memory
#define index_alpha                anomaly_argon2_index_alpha
#define validate_inputs            anomaly_argon2_validate_inputs
#define initial_hash               anomaly_argon2_initial_hash
#define fill_first_blocks          anomaly_argon2_fill_first_blocks
#define initialize                 anomaly_argon2_initialize
#define finalize                   anomaly_argon2_finalize
#define fill_segment               anomaly_argon2_fill_segment
#define fill_memory_blocks         anomaly_argon2_fill_memory_blocks

/* src/encoding.h */
#define encode_string              anomaly_argon2_encode_string
#define decode_string              anomaly_argon2_decode_string
#define b64len                     anomaly_argon2_b64len
#define numlen                     anomaly_argon2_numlen

/* src/thread.h */
#define argon2_thread_create       anomaly_argon2_thread_create
#define argon2_thread_join         anomaly_argon2_thread_join
#define argon2_thread_exit         anomaly_argon2_thread_exit

/* src/blake2/blake2.h */
#define blake2b_init               anomaly_argon2_blake2b_init
#define blake2b_init_key           anomaly_argon2_blake2b_init_key
#define blake2b_init_param         anomaly_argon2_blake2b_init_param
#define blake2b_update             anomaly_argon2_blake2b_update
#define blake2b_final              anomaly_argon2_blake2b_final
#define blake2b                    anomaly_argon2_blake2b
#define blake2b_long               anomaly_argon2_blake2b_long

#endif /* ANOMALY_ARGON2_INTERNAL_PREFIX_H */
