package ghidrarax.application.cpu;

import static org.junit.jupiter.api.Assertions.*;
import ghidrarax.application.execution.Inputs;
import ghidrarax.application.execution.Model.Cell;
import ghidrarax.application.execution.Model.Target;
import java.util.List;
import org.junit.jupiter.api.Test;

public final class SetupTest {
    private static final Target TARGET=new Target(1,"source",4,"AARCH64:LE:64:v8A","ram",0x1000,0x1020);
    private static final Abi ABI=Abi.identify(TARGET.language(),"default",true,
        List.of("X0","X1","X2","X3","X4","X5","X6","X7"),"X0");

    @Test public void initialMemoryIsLittleEndianAndManualStubsHavePriority() {
        var form=new Setup("42 0xffffffffffffffff","0x5000 256 rw 414243444500\n0x6000 8 r",
            "0x8888 strlen 0x55 0x5000 61626364\n0x9999 custom 3",
            "x 0x1004 1 stop\nr 0x5000 16 log\nw 0x5000 1 stop",true);
        var image=form.build(TARGET,Inputs.parse(TARGET.language(),"X4=3"),ABI,
            List.of(new CpuImage.Call(0x8888,"strlen",null),new CpuImage.Call(0x6000,"copy",null)));
        assertEquals(3,image.regions().size(),"include mappings");
        assertTrue(image.cells().contains(Cell.constant("ram@0000000000005000",48,0x4544434241L)));
        assertTrue(image.cells().contains(Cell.constant("X0",64,42)));
        assertTrue(image.cells().contains(Cell.constant("X1",64,-1L)));
        assertTrue(image.cells().contains(Cell.constant("X4",64,3)));
        assertEquals(3,image.calls().size());
        assertEquals(0x55,image.calls().getFirst().stub().result());
        assertEquals(0x64636261L,image.calls().getFirst().stub().writes().getFirst().bits());
        assertTrue(form.monitor("ram").before("ram",1,0x1004));
        var ordinary=new Setup("","","","",false);
        assertFalse(ordinary.build(TARGET,List.of(),null,List.of()).function());
        assertFalse(ordinary.monitor("ram").before("ram",1,0x1000));
        assertEquals(4,Inputs.parse("x86:LE:64:default","RSI=0 RDX=1 R8=2 R9=3").size());
    }

    @Test public void ambiguousArgumentsAndInvalidRowsFailBeforeExecution() {
        var bad=new Setup("1","","","",true);
        var unknown=Abi.identify(TARGET.language(),"other",false,List.of(),"");
        assertThrows(IllegalArgumentException.class,()->bad.build(TARGET,List.of(),unknown,List.of()));
        var named=new Setup("","","","",false).build(TARGET,List.of(Cell.constant("X1",64,7)),unknown,List.of());
        assertTrue(named.function());
        assertEquals(1,named.cells().size());
        assertThrows(IllegalArgumentException.class,()->bad.build(TARGET,List.of(),null,List.of()));
        assertThrows(IllegalArgumentException.class,()->bad.build(TARGET,List.of(Cell.constant("X0",64,1)),ABI,List.of()));
        for (String code:List.of("1 2","1 2 rx","0x1 0 r","1 1 r 0001","0 256 r 0123456789abcdef00",
                "1 2 rw 0","1 2 r 00 extra","-1 8 r")) {
            assertThrows(IllegalArgumentException.class,()->
                new Setup("",code,"","",true).build(TARGET,List.of(),null,List.of()),code);
        }
        for (String code:List.of("1 foo", "1 foo 0 3","1 foo 0 3 88 0","1 foo 0 3 xxx","2 foo 3\n2 bar 4")) {
            assertThrows(IllegalArgumentException.class,()->
                new Setup("","",code,"",true).build(TARGET,List.of(),ABI,List.of()),code);
        }
        assertThrows(IllegalArgumentException.class,()->
            new Setup("","","1 foo 0","",true).build(TARGET,List.of(),null,List.of()));
        for (String code:List.of("r 1 2", "r 3 4 y","z 3 4 log","x 2 4294967296 stop")) {
            assertThrows(IllegalArgumentException.class,()->new Setup("","","",code,true).monitor("ram"));
        }
    }

    @Test public void checkpointsKeepLineageAndCannotBeMixedAcrossPrograms() {
        var storage=new Checkpoints();
        var baseline=ABI.entry(TARGET,List.of(1L),"manual");
        var changed=ABI.entry(TARGET,List.of(2L,4L),"manual");
        var other=new Target(2,"new",4,TARGET.language(),"ram",TARGET.start(),TARGET.end());
        var first=storage.save(TARGET,8,12,baseline);
        assertEquals(1,first.id(),"first checkpoint");
        assertEquals(first,storage.get(TARGET,1));
        assertEquals(12,first.step());
        assertEquals(List.of(1L),storage.ids(TARGET));
        assertTrue(storage.ids(other).isEmpty());
        assertThrows(IllegalArgumentException.class,()->storage.get(other,1));
        assertThrows(IllegalArgumentException.class,()->storage.get(TARGET,88));
        assertTrue(storage.changes(first,changed).contains("X0"));
        assertTrue(storage.changes(first,changed).contains("X1"));
        assertFalse(storage.changes(first,changed).contains("X30"));
        assertTrue(storage.changes(first,baseline).isEmpty());
        var custom=new Setup("","\n0x6000 8 w","0x9000 test 0","",true)
            .build(TARGET,List.of(),ABI,List.of());
        assertTrue(storage.changes(first,custom).contains("Maps"));
        var small=new Checkpoints(1);
        assertThrows(IllegalStateException.class,()->small.save(TARGET,1,0,custom));
        for (int i=1;i<32;i++) {
            storage.save(TARGET,8,i,changed);
        }
        assertThrows(IllegalStateException.class,()->storage.save(TARGET,8,32,baseline));
        storage.forget(TARGET,1);
        assertEquals(33,storage.save(TARGET,9,0,baseline).id());
        storage.save(other,1,0,baseline);
        storage.close(other);
        assertEquals(32,storage.ids(TARGET).size());
        storage.close(TARGET);
        assertTrue(storage.ids(TARGET).isEmpty());
    }
}
