package ghidrarax.application.execution;

import static ghidrarax.application.execution.Model.*;
import static org.junit.jupiter.api.Assertions.*;
import java.util.List;
import org.junit.jupiter.api.Test;

public final class GuardTest {
    @Test public void virtualProcessStopsBetweenChunks() {
        guard.start();
        assertTrue(guard.resumeGuest(1,"Paused",true,0));
        assertFalse(guard.resumeGuest(0,"Paused",true,0));
        assertFalse(guard.resumeGuest(1,"Exited(7)",true,0));
        assertFalse(guard.resumeGuest(1,"Paused",false,0));
        assertFalse(guard.resumeGuest(1,"Paused",true,5_000_000_000L));
        guard.cancel();
        assertFalse(guard.resumeGuest(1,"Paused",true,0));
    }

    @Test public void comparisonHonorsCancellationAndOneSharedDeadline() {
        guard.start();
        assertFalse(guard.stopped(true,4_999_999_999L));
        assertTrue(guard.stopped(true,5_000_000_000L));
        guard.cancel();
        assertTrue(guard.stopped(true,1));
    }

    private final RunGuard guard = new RunGuard(new Target(2,"A",4,"x86:LE:64:default","ram",10,20));

    @Test public void rejectsResultsThatArriveAfterAnEditOrAnotherRun() {
        var displayed=new java.util.ArrayList<Boolean>();
        for (long revision:List.of(4L,5L)) {
            guard.publish(revision,()->displayed.add(true),()->displayed.add(false));
        }
        assertEquals(List.of(true,false),displayed);
        var step=new Step(1,new Input(16,List.of(1),List.of()),new Change(17,"fixture","x",List.of()));
        var shown=new Snapshot(1,1,2,"Paused",17,List.of(step));
        var fresh=new Snapshot(2,0,3,"Ready",10,List.of());
        var requested=new Location(2,1,1,"A",4,"ram",16);
        assertTrue(guard.permitsPage(true,shown,shown,requested));
        assertFalse(guard.permitsPage(true,shown,fresh,requested));
        assertFalse(guard.permitsPage(false,shown,shown,requested));
    }

    @Test public void cancelOnlyTheActiveExecution() {
        guard.cancel();
        assertFalse(guard.stopped(true));
        guard.start();
        assertFalse(guard.stopped(true));
        assertTrue(guard.stopped(false));
        guard.cancel();
        assertTrue(guard.stopped(true));
        guard.finish();
        assertFalse(guard.stopped(true));
        assertFalse(guard.current(false,4));
        assertFalse(guard.current(true,8));
        assertTrue(guard.current(true,4));
    }

    @Test public void navigationMustMatchEveryCoordinate() {
        var step = new Step(5,new Input(16,List.of(1),List.of()),new Change(17,"fixture","x",List.of()));
        var view = new Snapshot(1,5,2,"Paused",17,List.of(step));
        var correct = new Location(2,1,5,"A",4,"ram",16);
        assertTrue(guard.permits(true,view,correct));
        assertFalse(guard.permits(false,view,correct));
        for (var bad : List.of(new Location(3,1,5,"A",4,"ram",16),
                new Location(2,2,5,"A",4,"ram",16),new Location(2,1,6,"A",4,"ram",16),
                new Location(2,1,5,"B",4,"ram",16),new Location(2,1,5,"A",5,"ram",16),
                new Location(2,1,5,"A",4,"rom",16),new Location(2,1,5,"A",4,"ram",17))) {
            assertFalse(guard.permits(true,view,bad));
        }
    }
}
