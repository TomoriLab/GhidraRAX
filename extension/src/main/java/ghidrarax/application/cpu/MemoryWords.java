package ghidrarax.application.cpu;

import static ghidrarax.application.execution.Model.*;

import ghidrarax.domain.value.Knowledge;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Snapshot words are overlapping views of little-endian bytes. Never publish a stale alias. */
public final class MemoryWords {
    private final Map<String,Cell> cells;

    public MemoryWords(Map<String,Cell> cells) {this.cells=cells;}

    private static long address(String name) {return Long.parseUnsignedLong(name.substring(4),16);}

    private static long undefined(Cell cell) {
        long mask=0;
        for (var range:cell.unknown()) {
            if (range.reason().equals("arch_undefined")) {
                mask|=Knowledge.interval(range.start(),range.length(),cell.width());
            }
        }
        return mask;
    }

    private static List<Range> reasons(int width,long known,long undefined) {
        var ranges=new ArrayList<Range>();
        for (int start=0;start<width;) {
            if ((known&(1L<<start))!=0) {
                start++;
                continue;
            }
            boolean architectural=(undefined&(1L<<start))!=0;
            int end=start+1;
            while (end<width && (known&(1L<<end))==0 && ((undefined&(1L<<end))!=0)==architectural) {
                end++;
            }
            ranges.add(new Range(start,end-start,architectural?"arch_undefined":"missing_input"));
            start=end;
        }
        return ranges;
    }

    private static Cell overlay(Cell old,Cell update) throws IOException {
        long base=address(old.name());
        long incoming=address(update.name());
        if (old.name().equals(update.name()) && old.width()<=update.width()) {
            return update;
        }
        long bits=old.bits();
        long known=old.known();
        long undef=undefined(old);
        boolean touched=false;
        for (int i=0;i<old.width()/8;i++) {
            long offset=base+i-incoming;
            if (Long.compareUnsigned(offset,update.width()/8)>=0) {
                continue;
            }
            int shift=(int)offset*8;
            int to=i*8;
            long keep=~(255L<<to);
            bits=(bits&keep)|(((update.bits()>>>shift)&255L)<<to);
            known=(known&keep)|(((update.known()>>>shift)&255L)<<to);
            undef=(undef&keep)|(((undefined(update)>>>shift)&255L)<<to);
            touched=true;
        }
        if (!touched) {
            return old;
        }
        if (old.version()==-1L) {
            throw new IOException("Aliased memory version overflow");
        }
        return new Cell(old.name(),old.version()+1,old.width(),bits,known,reasons(old.width(),known,undef));
    }

    public void write(Cell word) throws IOException {
        for (var item:cells.entrySet()) {
            if (item.getKey().startsWith("ram@")) {
                item.setValue(overlay(item.getValue(),word));
            }
        }
        cells.putIfAbsent(word.name(),word);
    }

    public byte[] read(String name,int length) throws IOException {
        long base=address(name);
        var bytes=new byte[length];
        for (int i=0;i<length;i++) {
            boolean present=false;
            for (var cell:cells.values()) {
                if (!cell.name().startsWith("ram@")) {
                    continue;
                }
                long offset=base+i-address(cell.name());
                if (Long.compareUnsigned(offset,cell.width()/8)>=0) {
                    continue;
                }
                int shift=(int)offset*8;
                byte value=(byte)(cell.bits()>>>shift);
                if ((cell.known()>>>shift&255L)!=255L || (present && bytes[i]!=value)) {
                    throw new IOException("Unknown or conflicting memory byte");
                }
                bytes[i]=value;
                present=true;
            }
            if (!present) {
                throw new IOException("Unregistered memory access");
            }
        }
        return bytes;
    }
}
