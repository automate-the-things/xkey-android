// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.transport

import java.io.IOException

/**
 * Thrown when a message is too large for its link: over the frame size of the
 * length-prefixed stream framing (see [StreamMessageFraming.MAX_MESSAGE_SIZE]),
 * or over the Bluetooth fragment limit (see
 * [com.automatethethings.xkey.ble.Fragmenter.maxMessageSize]). It is an
 * [IOException], like any other failure to send a message.
 */
class MessageTooLargeException(
    message: String,
    cause: Throwable? = null
) : IOException(message, cause)
