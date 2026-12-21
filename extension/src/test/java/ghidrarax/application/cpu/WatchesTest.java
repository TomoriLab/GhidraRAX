package ghidrarax.application.cpu;

import static ghidrarax.application.cpu.Watches.*;
import static org.junit.jupiter.api.Assertions.*;
import ghidrarax.application.execution.Model.Change;
import ghidrarax.application.execution.Model.Input;
import ghidrarax.application.execution.Model.Step;
import java.util.List;
import org.junit.jupiter.api.Test;

public final class WatchesTest {
    private static final Step FIRST=new Step(1,new Input(3,List.of(),List.of()),
        new Change(7,"ghidra","str.w",List.of()));

    @Test public void bothEndsOfUnsignedRangesAreChecked() {
        assertThrows(IllegalArgumentException.class,()->new Rule("ram",-1L,2,Action.READ,true));
        assertThrows(IllegalArgumentException.class,()->new Rule("ram",0,0,Action.WRITE,true));
        var read=new Rule("ram",-4L,4,Action.READ,true);
        var high=new Touch(-8L,5,false);
        var low=new Touch(-8L,4,false);
        var write=new Rule("ram",-5L,4,Action.WRITE,false);
        var monitor=new Watches(List.of(read,write));
        assertFalse(monitor.after("rom",FIRST,List.of(high)));
        assertFalse(monitor.after("ram",FIRST,List.of(low,new Touch(0,4,false))));
        assertTrue(monitor.after("ram",FIRST,List.of(high)));
        assertFalse(monitor.after("ram",FIRST,List.of(new Touch(-3L,1,true))));
        assertTrue(monitor.hits().isEmpty());
        monitor.confirm();
        assertEquals(List.of(read,write),monitor.hits().stream().map(Hit::rule).toList());
        monitor.begin();
        assertTrue(monitor.after("ram",FIRST,List.of(high)));
        monitor.begin();
        monitor.confirm();
        assertEquals(2,monitor.hits().size());
    }

    @Test public void resumeSuppressesOnlyOneBoundary() {
        var watches=new Watches(List.of(new Rule("ram",3,2,Action.EXECUTE,true)));
        assertFalse(watches.before("ram",1,5));
        assertTrue(watches.before("ram",2,3));
        watches.confirm();
        assertFalse(watches.before("ram",2,3));
        assertTrue(watches.before("ram",3,3));
        assertTrue(watches.before("ram",4,4));
        watches.reset();
        assertTrue(watches.before("ram",1,4));
        assertTrue(watches.hits().isEmpty());
    }
}
