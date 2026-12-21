package ghidrarax.application.analysis;

import java.util.List;

/** All offsets in a report refer to one address space of one program revision. */
public record FunctionReport(long revision,String space,long entry,String name,String prototype,
        List<Instruction> listing,List<Edge> edges,List<String> references,List<String> symbols,
        List<String> strings,List<String> locals,String decompiled,String status) {
    public record Instruction(long address,String assembly,List<String> pcode) {
        public Instruction { pcode=List.copyOf(pcode); }
    }

    public record Edge(long source,long target,String kind) {}

    public FunctionReport {
        listing=List.copyOf(listing);
        edges=List.copyOf(edges);
        references=List.copyOf(references);
        symbols=List.copyOf(symbols);
        strings=List.copyOf(strings);
        locals=List.copyOf(locals);
    }
}
