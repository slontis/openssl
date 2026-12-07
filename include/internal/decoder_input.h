/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */
/** @file decoder_input.h
 * @brief Experimental private input hints shared by core and built-in decoders.
 */
#ifndef OSSL_INTERNAL_DECODER_INPUT_H
#define OSSL_INTERNAL_DECODER_INPUT_H
#pragma once

#include <stddef.h>
#include <openssl/core_names.h>

/**
 * @brief Native payload range within the complete decoder input.
 *
 * A validated, ordinary rsaEncryption SPKI or version-0 PKCS#8 container with
 * absent or NULL parameters and no attributes can supply the offset and length
 * of its DER RSAPublicKey or RSAPrivateKey. These hints apply to the next buffer
 * decode only. The complete original container is still the decoder input.
 * Core uses the native range
 * when advertised, or the offset/length parameter pair when both are advertised.
 * Providers advertising neither form receive no input hints.
 * This experimental in-process value is not a serialized key format.
 */
typedef struct {
    size_t offset; /**< Bytes preceding the inspected payload in the input. */
    size_t length; /**< Encoded payload length. */
} OSSL_DECODER_PAYLOAD;
#endif
