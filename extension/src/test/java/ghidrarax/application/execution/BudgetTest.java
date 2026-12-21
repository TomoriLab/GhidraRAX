package ghidrarax.application.execution;

import static ghidrarax.application.execution.Model.*;
import static org.junit.jupiter.api.Assertions.*;

import ghidrarax.infrastructure.guest.FixtureGuest;
import ghidrarax.infrastructure.ipc.WorkerClient;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

public final class BudgetTest {
    @Test public void elapsedBudgetDoesNotCommitTheNextRead() throws Exception {
        var target=new Target(31,"limit",4,"AARCH64:LE:64:v8A","ram",4096,4108);
        Path binary=Path.of(System.getProperty("rax.root"),"target/debug/rax-worker");
        var process=new ProcessBuilder(binary.toString(),"--build-info").start();
        String metadata=new String(process.getInputStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8);
        assertEquals(0,process.waitFor());
        var timer=new AtomicLong();
        try (var peer=new WorkerClient(binary,metadata,ignored->{},ignored->{})) {
            peer.open(target);
            var session=new Session(target,peer,new FixtureGuest(target),()->timer.getAndAdd(5_000_000_000L));
            Snapshot paused=session.execute("run",10,()->false);
            assertEquals("Paused",paused.state());
            assertEquals(4096,paused.pc());
            assertEquals(0,paused.confirmed());
        }
    }
}
