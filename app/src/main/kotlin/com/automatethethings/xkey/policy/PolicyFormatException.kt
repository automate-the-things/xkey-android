// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.policy

/**
 * A policy file, or a part of one, is not in the accepted form: malformed or
 * non-canonical JSON, a value outside the accepted range, or input over a
 * size or nesting limit. The message says what was refused and where.
 */
class PolicyFormatException(message: String, cause: Throwable? = null) : Exception(message, cause)
