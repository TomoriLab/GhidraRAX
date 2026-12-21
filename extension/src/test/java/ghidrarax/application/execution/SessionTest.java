package ghidrarax.application.execution;

import static ghidrarax.application.execution.Model.*;
import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.util.List;
import org.junit.jupiter.api.Test;

public final class SessionTest {
    private static final Target RANGE = new Target(1, "program", 2, "x86:LE:64:default",
        "ram", 4096, 4128);

    private static final class Probe implements Guest, WorkerPort {
        long pc = 4096;
        long saved = pc;
        long through;
        int writes;
        int mode;
        int queries;
        int restores;
        int confirmations;
        String state = "Ready";

        @Override public long pc() { return pc; }
        @Override public Input read() { return new Input(pc, List.of(), List.of()); }
        @Override public Step apply(Step step) {
            writes++;
            pc = step.change().nextPc();
            return mode == 3 ? new Step(1000, step.input(), step.change()) : step;
        }
        @Override public void rollback() { pc = saved; }
        @Override public void confirm() { saved = pc; confirmations++; }
        @Override public void reset() { pc = 4096; saved = pc; }
        @Override public Snapshot open(Target target) { return status(); }
        @Override public Snapshot request(String name) {
            state = name;
            return status();
        }
        @Override public Step decide(long seq, Input input) throws IOException {
            if (mode == 5) {
                throw new IOException("no decision");
            }
            if (mode == 7) {
                input = new Input(0,List.of(),List.of());
            }
            return new Step(mode == 6 ? 100 : seq, input, new Change(pc + 4, "fixture", "fold_xor", List.of()));
        }
        @Override public void applied(Step step) {}
        @Override public void save(long version, List<Step> steps, String stop) throws IOException {
            if (mode == 1) {
                throw new Session.StorageFailure();
            }
            through = steps.getLast().sequence();
            state = stop;
            if (mode == 2 || mode == 4) {
                throw new SocketTimeoutException("response lost");
            }
        }
        @Override public void query(long first, long last) throws IOException {
            queries++;
            if (mode == 4) {
                throw new IOException("worker unavailable");
            }
            assertEquals(through, last);
        }
        @Override public void restored(long address, long seq) {
            assertEquals(saved, address);
            assertEquals(through, seq);
            restores++;
        }
        @Override public void end(String reason) { state = reason; }
        @Override public Snapshot status() {
            return new Snapshot(16, through, 1, state, pc, List.of());
        }
        @Override public void inspect() {}
        @Override public void invalidate() {}
        @Override public void close() {}
    }

    @Test public void selectionAndRangeIdentity() {
        assertTrue(RANGE.contains(4096), "start belongs to selection");
        assertFalse(RANGE.contains(4095));
        assertFalse(RANGE.contains(4128));
        assertTrue(new Target(1, "a", 1, "AARCH64:LE:64:v8A", "ram", -10, -1).contains(-2));
        assertThrows(IllegalArgumentException.class, () -> new Target(1, "", 1, "x86:LE:64:default","ram",0,1));
        assertThrows(IllegalArgumentException.class, () -> new Target(1, "p", 1, "x86:LE:64:default","",0,1));
        assertThrows(IllegalArgumentException.class, () -> new Target(1, "p", 1, "arm","ram",0,1));
        assertThrows(IllegalArgumentException.class, () -> new Target(1, "p", 1, "AARCH64:LE:64:v8A","ram",4,4));
    }

    @Test public void masksAndRanges() {
        assertEquals(0xffff_ffffL, Cell.constant("W0",32,1).known(), "32-bit mask");
        assertEquals(-1L, Cell.constant("X0",64,-1).known());
        for (int width : new int[]{0,65}) {
            assertThrows(IllegalArgumentException.class, () -> Cell.constant("X",width,0));
        }
        var high = new Range(32,32,"missing_input");
        var value = new Cell("X0",0,64,1,0xffff_ffffL,List.of(high));
        assertEquals(List.of(high),value.unknown());
        assertThrows(IllegalArgumentException.class, () -> new Cell("X",0,64,0,0,List.of(high)));
        assertThrows(IllegalArgumentException.class, () -> new Cell("X",0,64,0,-1,List.of(high)));
        assertThrows(IllegalArgumentException.class, () -> Cell.constant("X",1,2));
        assertThrows(IllegalArgumentException.class, () -> new Cell("X",0,1,0,3,List.of()));
        for (Range bad : List.of(new Range(-1,1,"missing_input"),new Range(0,0,"missing_input"),
                new Range(1,1,"missing_input"),new Range(0,1,"fault"))) {
            assertThrows(IllegalArgumentException.class, () -> new Cell("X",0,1,0,0,List.of(bad)));
        }
        assertEquals(0,new Cell("AF",1,1,0,0,List.of(new Range(0,1,"arch_undefined"))).known());
    }

    @Test public void storesOnlyConfirmedSteps() throws Exception {
        Probe p = new Probe();
        var session = new Session(RANGE,p,p);
        assertEquals(1,session.execute("step",1,()->false).confirmed(),"confirmed one step");
        assertEquals(4,session.execute("run",3,()->false).confirmed());
        assertEquals(4112,p.pc);
        assertEquals(2,p.confirmations);
        assertEquals(8,session.execute("run",20,()->false).confirmed());
        assertEquals("complete",p.state);
        session.execute("reset",1,()->false);
        assertEquals(4096,p.pc);
        session.execute("rerun",1,()->false);
        assertEquals(4100,p.pc);
        assertThrows(IllegalArgumentException.class,()->session.execute("run",0,()->false));
    }

    @Test public void rollbackAndLostReceiptHaveDifferentOutcomes() throws Exception {
        for (int mode : new int[]{1,2,3,4,5,6,7}) {
            Probe p = new Probe();
            p.mode = mode;
            var session = new Session(RANGE,p,p);
            if (mode == 2) {
                assertEquals(2,session.execute("run",2,()->false).confirmed());
                assertEquals(4104,p.pc);
                assertEquals(2,p.writes);
                assertEquals(1,p.queries);
                assertEquals(1,p.confirmations);
            } else {
                assertThrows(IOException.class,()->session.execute("run",2,()->false));
                if (mode == 4) {
                    assertEquals(1,p.queries);
                    assertEquals(0,p.restores);
                    assertEquals(0,p.confirmations);
                } else {
                    assertEquals(4096,p.pc);
                    assertEquals(mode==1?1:0,p.restores);
                }
            }
        }
    }

    @Test public void cancellationAndBounds() throws Exception {
        Probe p=new Probe();
        var session=new Session(RANGE,p,p);
        session.execute("run",5,()->true);
        assertEquals("cancelled",p.state);
        assertEquals(0,p.writes);
        session.execute("run",5,()->p.writes==1);
        assertEquals(1,p.writes);
        assertEquals(1,p.through);
        assertEquals("cancelled",p.state);
    }
}
