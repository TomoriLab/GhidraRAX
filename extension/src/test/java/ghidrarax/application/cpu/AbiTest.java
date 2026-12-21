package ghidrarax.application.cpu;

import static org.junit.jupiter.api.Assertions.*;

import ghidrarax.application.execution.Model.Cell;
import ghidrarax.application.execution.Model.Target;
import java.util.List;
import java.util.stream.LongStream;
import org.junit.jupiter.api.Test;

public final class AbiTest {
    private static final String ARM="AARCH64:LE:64:v8A";
    private static final String X86="x86:LE:64:default";
    private static final List<String> INTEGER=List.of("RDI","RSI","RDX","RCX","R8","R9");
    private static final List<String> WORDS=List.of("X0","X1","X2","X3","X4","X5","X6","X7");

    @Test public void integerArgumentsAndReturnAreAligned() {
        for (String lang:List.of(ARM,X86)) {
            boolean arm=lang.equals(ARM);
            var target=new Target(1,"program",1,lang,"ram",0x1000,0x1100);
            var abi=Abi.identify(lang,arm?"default":"gcc",true,arm?WORDS:INTEGER,arm?"X0":"RAX");
            assertEquals(arm?"AAPCS64":"System V AMD64",abi.name(),"confirmed ABI");
            var image=abi.entry(target,LongStream.range(1,11).boxed().toList(),"manual");
            assertEquals("manual",image.sources().get(arm?"X0":"RDI"));
            assertEquals("abi",image.sources().get(arm?"X30":"RSP"));
            assertTrue(image.function());
            assertTrue(image.cells().contains(Cell.constant(arm?"X7":"R9",64,arm?8:6)));
            assertTrue(image.cells().contains(Cell.constant(arm?"SP":"RSP",64,arm?0x70000000L:0x6ffffff8L)));
            assertTrue(image.cells().contains(Cell.constant(arm?"X30":"ram@000000006ffffff8",64,0x1100)));
            assertTrue(image.cells().contains(Cell.constant("ram@0000000070000000",64,arm?9:7)));
            assertThrows(IllegalArgumentException.class,()->abi.entry(target,java.util.Collections.nCopies(65,1L),"manual"));
        }
    }

    @Test public void refusesToGuessACustomCallingConvention() {
        var target=new Target(1,"program",1,X86,"ram",0x1000,0x1100);
        for (var abi:List.of(Abi.identify(X86,"windows",true,INTEGER,"RAX"),
            Abi.identify(X86,"gcc",false,INTEGER,"RAX"),Abi.identify(X86,"gcc",true,WORDS,"RAX"),
            Abi.identify(ARM,"default",true,WORDS,"X1"),Abi.identify(ARM,"windows",true,WORDS,"X0"))) {
            assertEquals("Explicit inputs",abi.name());
            assertThrows(IllegalArgumentException.class,()->abi.entry(target,List.of(1L),"manual"));
        }
    }
}
