package ghidrarax.application.process;

import ghidrarax.application.execution.Model.Snapshot;
import java.util.List;
import java.util.Locale;

public record ProcessReport(Snapshot snapshot,String text,List<CallSite> sites) {
    public record CallSite(long sequence,long pc,String name) {
        @Override public String toString() {
            return String.format(Locale.ROOT,"#%d  %s   0x%x",sequence,name,pc);
        }
    }
    public ProcessReport {
        sites=List.copyOf(sites);
    }
}
