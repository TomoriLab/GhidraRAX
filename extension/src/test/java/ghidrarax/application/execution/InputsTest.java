package ghidrarax.application.execution;

import static org.junit.jupiter.api.Assertions.*;
import java.util.List;
import org.junit.jupiter.api.Test;

public final class InputsTest {
    @Test public void parsesWordsAndUnsignedAddresses() {
        String amd="x86:LE:64:default";
        String arm="AARCH64:LE:64:v8A";
        var input=Inputs.parse(amd," edi=0, rax=0xffffffffffffffff  zf=1 ");
        assertEquals(3,input.size(),"input count");
        assertEquals("RDI",input.getFirst().name());
        assertEquals(64,input.getFirst().width());
        assertEquals(-1L,input.get(1).bits());
        assertEquals(1,input.getLast().width());
        assertEquals(0x20000000000001L,Inputs.parse(arm,"X0=0x0020000000000001").getFirst().bits());
        assertEquals(Long.MIN_VALUE,Inputs.parse(arm,"SP=0x8000000000000000").getFirst().bits());
        assertEquals(0xffff_ffffL,Inputs.parse(arm,"W0=0xffffffff").getFirst().bits());
        assertEquals("X8",Inputs.parse(arm,"X8=1").getFirst().name());
        assertEquals("X29",Inputs.parse(arm,"X29=1").getFirst().name());
        assertEquals("X30",Inputs.parse(arm,"W30=1").getFirst().name());
        assertEquals("R10",Inputs.parse(amd,"R10=1").getFirst().name());
        assertEquals("R15",Inputs.parse(amd,"R15=1").getFirst().name());
        assertEquals("RBP",Inputs.parse(amd,"EBP=1").getFirst().name());
        assertTrue(Inputs.parse(amd,"  ").isEmpty());
        assertEquals(1,Inputs.parse(arm,"C=1").getFirst().width());
        for (String bad : List.of("RDI=-1","EDi=0x100000000","edi=1 rdi=2","RAX=bad","RSP",
                "RIP=0","X1=9","ZF=2","RAX=0x10000000000000000")) {
            assertThrows(IllegalArgumentException.class,()->Inputs.parse(amd,bad),bad);
        }
        assertThrows(IllegalArgumentException.class,()->Inputs.parse(arm,"RAX=1"));
    }
}
