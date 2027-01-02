// SPDX-License-Identifier: AGPL-3.0-only
import org.signal.argon2.Argon2;
import org.signal.argon2.MemoryCost;
import org.signal.argon2.Type;
import org.signal.argon2.Version;

/**
 * Prints the hex tag of org.signal:argon2 13.1 for hex input and salt, built
 * exactly as xKey's PinHasher and Argon2PassphraseHasher built it before the
 * move to Bouncy Castle. usage: SignalKat <input-hex> <salt-hex>
 *
 * Both arguments must be whole bytes of hex digits ({@link KatHex#unhex});
 * a malformed one fails before anything is derived.
 */
public final class SignalKat {
    public static void main(String[] args) throws Exception {
        if (args.length != 2) {
            throw new IllegalArgumentException("usage: SignalKat <input-hex> <salt-hex>");
        }
        byte[] input = KatHex.unhex(args[0]);
        byte[] salt = KatHex.unhex(args[1]);
        Argon2 argon2 = new Argon2.Builder(Version.V13)
            .type(Type.Argon2id)
            .memoryCost(MemoryCost.KiB(65536))
            .parallelism(4)
            .iterations(3)
            .hashLength(32)
            .build();
        byte[] hash = argon2.hash(input, salt).getHash();
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) sb.append(String.format("%02x", b & 0xff));
        System.out.println(sb);
    }
}
