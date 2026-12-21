package ghidrarax.application.cpu;

import ghidrarax.application.execution.Model.Cell;
import ghidrarax.application.execution.Model.Target;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;

/** One workspace per open Program. IDs survive deletion and restore. */
public final class Checkpoints {
    public record Saved(long id,Target owner,long run,long step,CpuImage image) {}
    private final Map<Long,Saved> saved=new LinkedHashMap<>();
    private final long capacity;
    private long next=1;
    private long used;

    public Checkpoints() {this(256L<<20);}

    Checkpoints(long capacity) {this.capacity=capacity;}

    private static long storage(CpuImage image) {
        // Reserve the worst-case bit-reason list for every word and the complete call plan.
        return 256L+image.cells().size()*4096L+image.regions().size()*64L+
            image.calls().stream().mapToLong(c->512L+2L*c.name().length()).sum();
    }

    public synchronized Saved save(Target owner,long run,long step,CpuImage image) {
        long size=storage(image);
        if (ids(owner).size()>=32 || size>capacity-used) {
            throw new IllegalStateException("Checkpoint capacity reached. Remove a checkpoint first.");
        }
        var item=new Saved(next++,owner,run,step,image);
        saved.put(item.id(),item);
        used+=size;
        return item;
    }
    public synchronized Saved get(Target owner,long id) {
        var item=saved.get(id);
        if (item==null || !item.owner().equals(owner)) {
            throw new IllegalArgumentException("Select a checkpoint of this session");
        }
        return item;
    }
    public synchronized List<Long> ids(Target owner) {
        return saved.values().stream().filter(item->item.owner().equals(owner)).map(Saved::id).toList();
    }
    public synchronized void forget(Target owner,long id) {
        used-=storage(get(owner,id).image());
        saved.remove(id);
    }
    public synchronized void close(Target owner) {
        ids(owner).forEach(id->forget(owner,id));
    }

    private static Map<String,Cell> index(CpuImage image) {
        var cells=new LinkedHashMap<String,Cell>();
        image.cells().forEach(item->cells.put(item.name(),item));
        return cells;
    }

    public String changes(Saved from,CpuImage to) {
        var before=index(from.image());
        var after=index(to);
        var names=new TreeSet<>(before.keySet());
        names.addAll(after.keySet());
        StringBuilder report=new StringBuilder();
        if (from.image().pc()!=to.pc()) {
            report.append("PC   0x").append(Long.toHexString(from.image().pc())).append(" → 0x")
                .append(Long.toHexString(to.pc())).append('\n');
        }
        if (!from.image().regions().equals(to.regions())) {
            report.append("Maps   ").append(from.image().regions()).append(" → ").append(to.regions()).append('\n');
        }
        for (var name:names) {
            if (!Objects.equals(before.get(name),after.get(name))) {
                report.append(name).append("   ").append(before.get(name)).append(" → ")
                    .append(after.get(name)).append('\n');
            }
        }
        return report.toString();
    }
}
