package ghidrarax.infrastructure.ipc;

import static ghidrarax.application.execution.Model.*;
import static org.junit.jupiter.api.Assertions.*;

import com.google.gson.JsonObject;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

public final class TransportTest {
    private static final Path WORKER = Path.of(System.getProperty("rax.root"),"target/debug/rax-worker");
    private static final Target TARGET = new Target(7,"테스트",1,"x86:LE:64:default","ram",4096,4104);

    private static String metadata() throws Exception {
        Process process = new ProcessBuilder(WORKER.toString(), "--build-info").start();
        String result = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, process.waitFor());
        return result;
    }

    @Test public void frameBounds() throws Exception {
        var packet = new JsonObject();
        packet.addProperty("op", "한글");
        var bytes = new ByteArrayOutputStream();
        Frames.write(new DataOutputStream(bytes),packet);
        assertTrue(bytes.size() > 4, "nonempty frame");
        assertEquals(packet,Frames.read(new DataInputStream(new ByteArrayInputStream(bytes.toByteArray()))));
        for (byte[] invalid : List.of(new byte[0],new byte[4],new byte[]{0,16,0,1},
                new byte[]{0,0,0,1,-1},new byte[]{0,0,0,1,123},new byte[]{0,0,0,3,1})) {
            assertThrows(IOException.class, () -> Frames.read(new DataInputStream(new ByteArrayInputStream(invalid))));
        }
        for (String bad : List.of("{}","null","   ")) {
            byte[] body = bad.getBytes(StandardCharsets.UTF_8);
            bytes.reset();
            new DataOutputStream(bytes).writeInt(body.length);
            bytes.write(body);
            assertThrows(IOException.class, () -> Frames.read(new DataInputStream(new ByteArrayInputStream(bytes.toByteArray()))));
        }
        packet.addProperty("pc","0x9");
        assertThrows(IllegalArgumentException.class, () -> Messages.offset(packet,"pc"));
        var unsupported = new Step(1,new Input(12,List.of(),List.of()),new Change(16,"no-route","x",List.of()));
        assertThrows(IllegalArgumentException.class,() -> Messages.step(Messages.step(unsupported)));
        packet.addProperty("op","a".repeat(Frames.MAX));
        assertThrows(IOException.class, () -> Frames.write(new DataOutputStream(bytes),packet));
    }

    @Test public void incompatibleHandshake() throws Exception {
        String invalid = metadata().replace("linux_x86_64","linux_arm64");
        assertThrows(IOException.class, () -> {
            try (var bad = new WorkerClient(WORKER, invalid, ignored -> {}, ignored -> {})) {
                bad.status();
            }
        });
    }

    @Test public void stepAndRetry() throws Exception {
        try (var peer = new WorkerClient(WORKER,metadata(), ignored -> {},ignored -> {})) {
            Snapshot start = peer.open(TARGET);
            assertNotNull(start,"opened worker");
            assertEquals(4096,start.pc());
            Snapshot status = peer.request("step");
            var input = new Input(4096,List.of(),List.of(Cell.constant("EAX",32,0x55),
                Cell.constant("ECX",32,0x11)));
            var step = peer.decide(1,input);
            assertEquals(0x44,step.change().writes().getFirst().bits());
            assertEquals(input,step.input());
            peer.applied(step);
            assertEquals(0, peer.status().confirmed());
            peer.save(status.version(),List.of(step),null);
            peer.query(1,1);
            assertThrows(IOException.class, () -> peer.query(2,2));
            assertThrows(IOException.class, () -> peer.restored(4096,0));
            assertEquals(List.of(step),peer.status().steps());
            peer.request("run");
            peer.end("complete");
            assertEquals("Stopped(Complete)",peer.status().state());
            peer.request("reset");
            peer.request("run");
            peer.request("cancel");
            peer.end("cancelled");
            assertEquals("Stopped(Cancelled)",peer.status().state());
            peer.invalidate();
            assertThrows(IOException.class, () -> peer.request("step"));
        }
    }
}
