package ghidrarax.application.cpu;

import ghidrarax.application.execution.Model.Cell;
import ghidrarax.application.execution.Model.Target;
import java.util.List;
import java.util.Map;

/** An image owns guest values only. Host handles and emulator caches never cross a checkpoint. */
public record CpuImage(long pc,List<Cell> cells,List<Region> regions,List<Call> calls,
        Map<String,String> sources,boolean userMode,boolean function,long limit) {
    public record Region(long base,long size,boolean read,boolean write) {}
    public record Patch(long address,int size,long bits) {}
    public record Stub(long result,List<Patch> writes) {
        public Stub { writes=List.copyOf(writes); }
    }
    public record Call(long address,String name,Stub stub) {}

    public CpuImage {
        cells=List.copyOf(cells);
        regions=List.copyOf(regions);
        calls=List.copyOf(calls);
        sources=Map.copyOf(sources);
    }

    public static CpuImage initial(Target target,List<Cell> seeds) {
        var sources=new java.util.LinkedHashMap<String,String>();
        sources.put(target.language().startsWith("AARCH64")?"SP":"RSP","abi");
        for (Cell cell:seeds) {
            sources.put(cell.name(),"manual");
        }
        return new CpuImage(target.start(),seeds,List.of(new Region(0x6ff00000,0x200000,true,true)),
            List.of(),sources,true,false,64L<<20);
    }
}
