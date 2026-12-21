package ghidrarax.application.cpu;

import static ghidrarax.application.cpu.CpuImage.*;
import ghidrarax.application.execution.Model.Cell;
import ghidrarax.application.execution.Model.Target;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;

/** Parse independent editor rows. No expression or host command is evaluated. */
public record Setup(String arguments,String mappings,String stubs,String watches,boolean userMode) {
    private static long number(String text) {
        return text.startsWith("0x") ? Long.parseUnsignedLong(text.substring(2),16)
            : Long.parseUnsignedLong(text,10);
    }

    private static Patch patch(long address,String text) {
        byte[] data=HexFormat.of().parseHex(text);
        if (data.length>8) {
            throw new IllegalArgumentException("An initial word holds at most eight bytes");
        }
        long bits=0;
        for (int i=0;i<data.length;i++) {
            bits|=Byte.toUnsignedLong(data[i])<<(8*i);
        }
        return new Patch(address,data.length,bits);
    }

    private static List<String[]> rows(String text) {
        return text.lines().map(String::strip).filter(line->!line.isEmpty())
            .map(line->line.split("\\s+")).toList();
    }

    public CpuImage build(Target target,List<Cell> registers,Abi abi,List<Call> imports) {
        var args=rows(arguments).stream().flatMap(java.util.Arrays::stream).map(Setup::number).toList();
        if (abi==null && (!args.isEmpty() || !stubs.isBlank())) {
            throw new IllegalArgumentException("Arguments and stubs require Emulate Function");
        }
        boolean explicit=abi!=null && abi.parameters().isEmpty();
        if (explicit && !args.isEmpty()) {
            throw new IllegalArgumentException("Unknown convention. Use explicit register inputs.");
        }
        var base=abi==null || explicit?CpuImage.initial(target,List.of()):abi.entry(target,args,"manual");
        var cells=new ArrayList<>(base.cells());
        var sources=new LinkedHashMap<>(base.sources());
        for (Cell register:registers) {
            if (cells.stream().anyMatch(c->c.name().equals(register.name()))) {
                throw new IllegalArgumentException("Conflicting ABI input "+register.name());
            }
            cells.add(register);
            sources.put(register.name(),"manual");
        }
        var regions=new ArrayList<>(base.regions());
        for (var row:rows(mappings)) {
            if (row.length<3 || row.length>4 || !row[2].matches("r|rw|w")) {
                throw new IllegalArgumentException("Use address size r|rw|w [hex bytes]");
            }
            long address=number(row[0]);
            int size=Integer.parseInt(row[1]);
            if (size<=0) {
                throw new IllegalArgumentException("Select a positive mapping size");
            }
            regions.add(new Region(address,size,row[2].contains("r"),row[2].contains("w")));
            if (row.length==4) {
                var data=patch(address,row[3]);
                if (data.size()>size) {
                    throw new IllegalArgumentException("Initial bytes exceed the mapping");
                }
                var name=String.format(Locale.ROOT,"ram@%016x",address);
                cells.add(Cell.constant(name,data.size()*8,data.bits()));
                sources.put(name,"manual");
            }
        }
        var calls=new LinkedHashMap<Long,Call>();
        if (!explicit) {
            imports.forEach(call->calls.put(call.address(),call));
        }
        var overrides=new HashSet<Long>();
        for (var row:rows(stubs)) {
            if (row.length!=3 && row.length!=5) {
                throw new IllegalArgumentException("Use address symbol return [address hex]");
            }
            long address=number(row[0]);
            if (!overrides.add(address)) {
                throw new IllegalArgumentException("Duplicate stub address");
            }
            List<Patch> patches=row.length==5?List.of(patch(number(row[3]),row[4])):List.of();
            calls.put(address,new Call(address,row[1],new Stub(number(row[2]),patches)));
        }
        return new CpuImage(base.pc(),cells,regions,List.copyOf(calls.values()),sources,
            userMode,abi!=null,base.limit());
    }

    public Watches monitor(String space) {
        var rules=new ArrayList<Watches.Rule>();
        for (var row:rows(watches)) {
            if (row.length!=4 || !row[3].matches("log|stop")) {
                throw new IllegalArgumentException("Use x|r|w address size log|stop");
            }
            var action=switch (row[0]) {
                case "x" -> Watches.Action.EXECUTE;
                case "r" -> Watches.Action.READ;
                case "w" -> Watches.Action.WRITE;
                default -> throw new IllegalArgumentException("Watch execute (x), read (r) or write (w)");
            };
            rules.add(new Watches.Rule(space,number(row[1]),Integer.parseInt(row[2]),
                action,row[3].equals("stop")));
        }
        return new Watches(rules);
    }
}
