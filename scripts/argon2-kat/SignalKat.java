import org.signal.argon2.Argon2;
import org.signal.argon2.MemoryCost;
import org.signal.argon2.Type;
import org.signal.argon2.Version;

/**
 * Prints the hex tag of org.signal:argon2 13.1 for hex input and salt, built
 * exactly as xKey's PinHasher and Argon2PassphraseHasher built it before the
 * move to Bouncy Castle. usage: SignalKat <input-hex> <salt-hex>
 */
public final class SignalKat {
    public static void main(String[] args) throws Exception {
        Argon2 argon2 = new Argon2.Builder(Version.V13)
            .type(Type.Argon2id)
            .memoryCost(MemoryCost.KiB(65536))
            .parallelism(4)
            .iterations(3)
            .hashLength(32)
            .build();
        byte[] hash = argon2.hash(unhex(args[0]), unhex(args[1])).getHash();
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) sb.append(String.format("%02x", b & 0xff));
        System.out.println(sb);
    }

    private static byte[] unhex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }
}
