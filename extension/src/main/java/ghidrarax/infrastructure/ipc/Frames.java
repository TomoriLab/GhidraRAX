package ghidrarax.infrastructure.ipc;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.Strictness;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/** JSON is provided by the Ghidra host. Count encoded bytes before allocation. */
public final class Frames {
    static final Gson JSON = new GsonBuilder().setStrictness(Strictness.STRICT).create();
    public static final int MAX = 1024 * 1024;

    private Frames() {}

    public static JsonObject read(DataInputStream input) throws IOException {
        int length = input.readInt();
        if (length < 1 || length > MAX) {
            throw new IOException("Invalid message length");
        }
        byte[] bytes = new byte[length];
        input.readFully(bytes);
        String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        try {
            JsonObject result = JSON.fromJson(text, JsonObject.class);
            if (result == null || !result.has("op")) {
                throw new IOException("Missing message type");
            }
            return result;
        } catch (JsonParseException error) {
            throw new IOException("Invalid packet", error);
        }
    }

    public static int write(DataOutputStream output, JsonObject packet) throws IOException {
        byte[] bytes = packet.toString().getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX) {
            throw new IOException("Frame exceeds byte limit");
        }
        output.writeInt(bytes.length);
        output.write(bytes);
        output.flush();
        return bytes.length;
    }
}
