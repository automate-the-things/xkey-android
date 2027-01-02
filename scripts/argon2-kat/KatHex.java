// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Strict hex decoding for the Argon2 known-answer fixtures. A fixture field
 * must be whole bytes of ASCII hex digits: an odd trailing digit, a sign or
 * any other character is refused rather than dropped, so a malformed record
 * cannot decode to a shorter input and still match.
 */
final class KatHex {
    private KatHex() {}

    static byte[] unhex(String s) {
        if (s.length() % 2 != 0) {
            throw new IllegalArgumentException(
                "hex has an odd number of digits (" + s.length() + "): " + s);
        }
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) ((digit(s, 2 * i) << 4) | digit(s, 2 * i + 1));
        }
        return out;
    }

    private static int digit(String s, int at) {
        char c = s.charAt(at);
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw new IllegalArgumentException(
            "hex has a non-hex character '" + c + "' at " + at + ": " + s);
    }
}
