package ghidrarax.infrastructure.guest;

import static ghidrarax.application.execution.Model.*;
import static org.junit.jupiter.api.Assertions.*;

import ghidrarax.application.execution.Session;
import ghidrarax.infrastructure.ipc.WorkerClient;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

public final class GuestTest {
    private static Target target(String arch) {
        return new Target(1, "example", 0, arch, "ram", 4096, 4108);
    }

    @Test public void restoreBeforePublication() throws Exception {
        FixtureGuest guest = new FixtureGuest(target("AARCH64:LE:64:v8A"));
        Input before = guest.read();
        assertEquals(2, before.reads().size(), "two fixture reads");
        Cell update = new Cell("W0",1,32,0x66,0xffff_ffffL,List.of());
        Step step = new Step(1,before,new Change(4100,"fixture","fold_xor",List.of(update)));
        assertEquals(step,guest.apply(step));
        assertEquals(4100,guest.pc());
        assertThrows(IOException.class, () -> guest.apply(step));
        guest.rollback();
        assertEquals(before,guest.read());
        guest.apply(step);
        guest.confirm();
        guest.rollback();
        assertEquals(update,guest.read().reads().getFirst());
        guest.reset();
        assertEquals(before,guest.read());
        assertThrows(IOException.class, () -> guest.apply(new Step(1,before,
            new Change(4100,"ghidra","test",List.of(update)))));
    }

    @Test public void workerAndGuestShareOneExecution() throws Exception {
        Path binary = Path.of(System.getProperty("rax.root"), "target/debug/rax-worker");
        Process info = new ProcessBuilder(binary.toString(),"--build-info").start();
        String metadata = new String(info.getInputStream().readAllBytes(),StandardCharsets.UTF_8);
        assertEquals(0,info.waitFor());
        for (String arch : List.of("x86:LE:64:default","AARCH64:LE:64:v8A")) {
            Target target = target(arch);
            try (var worker = new WorkerClient(binary,metadata, ignored -> {}, ignored -> {})) {
                worker.open(target);
                var session = new Session(target,worker,new FixtureGuest(target));
                Snapshot first = session.execute("step",1,()->false);
                assertEquals("Paused",first.state());
                Snapshot done = session.execute("run",4,()->false);
                assertEquals(first.run(),done.run());
                assertEquals(3,done.confirmed());
                assertEquals(4108,done.pc());
                assertEquals(0x66,done.steps().getLast().change().writes().getFirst().bits());
                assertEquals(2,session.execute("reset",1,()->false).run());
                assertEquals(4096,worker.status().pc());
            }
        }
    }
}
