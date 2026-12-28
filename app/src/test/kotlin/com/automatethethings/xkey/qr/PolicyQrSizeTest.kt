package com.automatethethings.xkey.qr

import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.WriterException
import com.google.zxing.common.BitMatrix
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.google.zxing.qrcode.encoder.Encoder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * How large a signed policy file one QR code carries. The base64url alphabet
 * needs the code's byte mode, one byte for each character, so the limit is
 * the 2953 bytes of the largest code (version 40) at error correction level L.
 */
class PolicyQrSizeTest {

    private val key = p256()

    @Test
    fun `the golden payload as a signed file is 2248 characters and makes one code at levels L and M`() {
        val golden = javaClass.classLoader!!.getResourceAsStream("enterprise-policy/golden-policy.json")!!
            .use { String(it.readBytes(), Charsets.UTF_8) }
        val file = String(sign(golden, key), Charsets.US_ASCII)

        assertEquals(2248, file.length)
        for (level in listOf(ErrorCorrectionLevel.L, ErrorCorrectionLevel.M)) {
            assertEquals("$level", file, decode(encode(file, level)))
        }
    }

    @Test
    fun `a file of 2953 characters makes one code at level L and one of 2954 makes none`() {
        val largest = String(sign(payloadOf(2036), key), Charsets.US_ASCII)
        assertEquals(2953, largest.length)
        assertEquals(largest, decode(encode(largest, ErrorCorrectionLevel.L)))

        val tooLarge = String(sign(payloadOf(2037), key), Charsets.US_ASCII)
        assertEquals(2954, tooLarge.length)
        assertThrows(WriterException::class.java) { encode(tooLarge, ErrorCorrectionLevel.L) }
    }

    /** A JSON payload of exactly [size] bytes. */
    private fun payloadOf(size: Int): String {
        val empty = """{"organization_name":""}"""
        return empty.dropLast(2) + "x".repeat(size - empty.length) + "\"}"
    }

    /** [text] as one code with a quiet zone, a few pixels to a module. */
    private fun encode(text: String, level: ErrorCorrectionLevel): BitMatrix {
        val modules = Encoder.encode(text, level).matrix
        val matrix = BitMatrix((modules.width + 2 * QUIET) * SCALE)
        for (x in 0 until modules.width) {
            for (y in 0 until modules.height) {
                if (modules.get(x, y) == 1.toByte()) matrix.setRegion((x + QUIET) * SCALE, (y + QUIET) * SCALE, SCALE, SCALE)
            }
        }
        return matrix
    }

    private fun decode(matrix: BitMatrix): String {
        val pixels = IntArray(matrix.width * matrix.height) { at ->
            if (matrix.get(at % matrix.width, at / matrix.width)) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
        }
        val image = BinaryBitmap(HybridBinarizer(RGBLuminanceSource(matrix.width, matrix.height, pixels)))
        return QRCodeReader().decode(image, mapOf(DecodeHintType.PURE_BARCODE to true)).text
    }

    private companion object {
        const val QUIET = 4
        const val SCALE = 4
    }
}
