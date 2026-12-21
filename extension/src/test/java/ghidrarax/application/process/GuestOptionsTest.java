package ghidrarax.application.process;

import static org.junit.jupiter.api.Assertions.*;
import java.util.List;
import org.junit.jupiter.api.Test;

public final class GuestOptionsTest {
    @Test public void guestNamesMustMapExplicitlyToOriginalFileBytes() {
        var spec=new GuestOptions("0 /app\n\n2 /lib/x","","","",1);
        assertEquals(2,spec.tree(3).size(),"guest tree");
        assertEquals("/app",spec.tree(3).getFirst().path());
        for (var invalid:List.of("","1","-1 /bad","3 /bad","1 app","1 /app\n2 /app","0 /../secret")) {
            assertThrows(IllegalArgumentException.class,()->
                new GuestOptions(invalid,"","","",1).tree(3));
        }
        assertThrows(IllegalArgumentException.class,()->GuestOptions.length(0));
        assertThrows(IllegalArgumentException.class,()->GuestOptions.length((128L<<20)+1));
        assertEquals(128<<20,GuestOptions.length(128L<<20));
        assertTrue(GuestOptions.sameBytes(List.of(255,6),new byte[]{-1,6},2));
        assertFalse(GuestOptions.sameBytes(List.of(255,7),new byte[]{-1,6},2));
        assertFalse(GuestOptions.sameBytes(List.of(255,6),new byte[]{-1,6},1));
    }
}
