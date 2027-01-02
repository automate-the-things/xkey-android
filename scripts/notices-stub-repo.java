// SPDX-License-Identifier: AGPL-3.0-only
// A Maven repository for scripts/notices-fetch-test.sh, on a free port of the
// loopback address. Every com.example part has a POM and an empty archive, with
// these exceptions: unpublished has no sources archive (404), the sources archive
// of broken and the POM of nopom are refused (403). It uses java.base alone.
//   java scripts/notices-stub-repo.java <file the port is written to>
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

class NoticesStubRepo {
    private static final byte[] EMPTY_ZIP = new byte[22];

    public static void main(String[] args) throws Exception {
        System.arraycopy(new byte[] {'P', 'K', 5, 6}, 0, EMPTY_ZIP, 0, 4);
        try (ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            // Moved into place, so the script never reads half a number.
            Path part = Path.of(args[0] + ".part");
            Files.writeString(part, server.getLocalPort() + "\n");
            Files.move(part, Path.of(args[0]), StandardCopyOption.ATOMIC_MOVE);
            while (true) {
                Socket client = server.accept();
                Thread thread = new Thread(() -> answer(client));
                thread.setDaemon(true);
                thread.start();
            }
        }
    }

    private static void answer(Socket client) {
        try (client) {
            BufferedReader in = new BufferedReader(new InputStreamReader(client.getInputStream(), StandardCharsets.ISO_8859_1));
            String request = in.readLine();
            if (request == null) return;
            String header = in.readLine();
            while (header != null && !header.isEmpty()) header = in.readLine();
            String path = request.split(" ")[1];
            String status = "200 OK";
            byte[] body = {};
            if (path.contains("/nopom/") || path.endsWith("/broken-1.0-sources.jar")) {
                status = "403 Forbidden";
            } else if (path.endsWith("/unpublished-1.0-sources.jar")) {
                status = "404 Not Found";
            } else if (path.endsWith(".pom")) {
                body = ("<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId><artifactId>"
                        + path.split("/")[3] + "</artifactId><version>1.0</version></project>").getBytes(StandardCharsets.UTF_8);
            } else if (path.endsWith(".jar")) {
                body = EMPTY_ZIP;
            } else {
                status = "404 Not Found";
            }
            OutputStream out = client.getOutputStream();
            out.write(("HTTP/1.1 " + status + "\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1));
            if (!request.startsWith("HEAD ")) out.write(body);
            out.flush();
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
}
