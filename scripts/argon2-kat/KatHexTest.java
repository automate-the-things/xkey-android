// SPDX-License-Identifier: AGPL-3.0-only
import java.util.Arrays;

/**
 * Tests {@link KatHex#unhex}: whole bytes decode, and a trailing digit or a
 * non-hex character is refused. Run by kat-hex-test.sh; exits non-zero on
 * the first failure.
 */
public final class KatHexTest {
    public static void main(String[] args) {
        decodes("", new byte[0]);
        decodes("00ff7F80", new byte[] {0x00, (byte) 0xff, 0x7f, (byte) 0x80});

        // A trailing digit: the old decoder dropped it and decoded "0011".
        refuses("00112");
        refuses("0");
        // Characters Integer.parseInt(..., 16) would have taken, and plain junk.
        refuses("+1");
        refuses("-1");
        refuses("0g");
        refuses("00 1");
        // A non-ASCII digit (FULLWIDTH DIGIT ONE), which Character.digit accepts.
        refuses("0１");
        System.out.println("ok   KatHex");
    }

    private static void decodes(String hex, byte[] want) {
        byte[] got = KatHex.unhex(hex);
        if (!Arrays.equals(got, want)) {
            fail("unhex(\"" + hex + "\") = " + Arrays.toString(got) + ", want " + Arrays.toString(want));
        }
    }

    private static void refuses(String hex) {
        try {
            byte[] got = KatHex.unhex(hex);
            fail("unhex(\"" + hex + "\") accepted malformed hex as " + Arrays.toString(got));
        } catch (IllegalArgumentException expected) {
            // refused, as it should be
        }
    }

    private static void fail(String message) {
        System.out.println("FAIL KatHex: " + message);
        System.exit(1);
    }
}
