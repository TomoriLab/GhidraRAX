package ghidrarax.application.cpu;

import static ghidrarax.application.execution.Model.*;
import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

public final class MemoryWordsTest {
    private static final String BASE="ram@0000000000001000";
    private static final String HIGH="ram@0000000000001004";
    @Test public void aNarrowWritePreservesBothUncertaintyClasses() throws Exception {
        var before=new Cell(BASE,3,64,0,0xff00_0000L,
            List.of(new Range(0,24,"missing_input"),new Range(32,8,"arch_undefined"),
                new Range(40,24,"missing_input")));
        var cells=new LinkedHashMap<String,Cell>();
        cells.put(BASE,before);
        var memory=new MemoryWords(cells);
        memory.write(new Cell(BASE,4,8,1,255,List.of()));
        assertEquals(List.of(new Range(8,16,"missing_input"),new Range(32,8,"arch_undefined"),
            new Range(40,24,"missing_input")),cells.get(BASE).unknown());
        assertEquals(1,cells.get(BASE).bits());
        assertThrows(IOException.class,()->memory.read(BASE,2));
        memory.write(Cell.constant(HIGH,32,0x44332211));
        assertArrayEquals(new byte[]{17,34,51,68},memory.read(HIGH,4));
        assertEquals(0x4433221100000001L,cells.get(BASE).bits());
        memory.write(Cell.constant(HIGH,32,9));
        assertEquals(9,cells.get(HIGH).bits());
        memory.write(Cell.constant("ram@0000000000002000",64,3));
        assertEquals(0x0000000900000001L,cells.get(BASE).bits());
    }

    @Test public void conflictsAndVersionOverflowDoNotAuthorizeAnAccess() {
        var cells=new LinkedHashMap<>(Map.of(BASE,new Cell(BASE,-1,64,0,-1,List.of()),
            HIGH,Cell.constant(HIGH,8,1)));
        var memory=new MemoryWords(cells);
        assertThrows(IOException.class,()->memory.read(HIGH,1));
        assertThrows(IOException.class,()->memory.write(Cell.constant("ram@0000000000001001",8,0xab)));
    }
}
