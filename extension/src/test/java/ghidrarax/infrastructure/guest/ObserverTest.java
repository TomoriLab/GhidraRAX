package ghidrarax.infrastructure.guest;

import static ghidrarax.application.execution.Model.*;
import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

public final class ObserverTest {
    @Test public void aMissingObserverIsNotEvidenceOfZeroExecutions() {
        var monitor=new Observer();
        assertFalse(monitor.applied(List.of()).monitored());
        assertThrows(IOException.class,()->monitor.verifyLength(1));
        assertEquals("P-code exception",monitor.fault(new IllegalArgumentException()).getMessage());
        monitor.threadCreated(null);
        assertEquals(2,monitor.applied(List.of("PC")).applications());
        monitor.threadCreated(null);
        assertFalse(monitor.applied(List.of()).monitored());
    }

    @Test public void missingOrTruncatedAccessIsRejected() {
        var monitor=new Observer();
        monitor.afterLoad(null,null,null,new byte[8],4,new byte[]{1,2,3,4});
        String name="ram@0000000000000000";
        assertThrows(IOException.class,()->monitor.verify(Map.of(),Map.of()));
        assertThrows(IOException.class,()->monitor.verify(Map.of(name,Cell.constant(name,8,1)),Map.of()));
        assertThrows(IOException.class,()->monitor.verify(Map.of(name,Cell.constant(name,32,0x01020304)),Map.of()));
        assertDoesNotThrow(()->monitor.verify(Map.of(name,Cell.constant(name,32,0x04030201)),Map.of()));
    }
}
