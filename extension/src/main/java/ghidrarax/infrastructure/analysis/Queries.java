package ghidrarax.infrastructure.analysis;

import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import ghidrarax.application.analysis.FunctionReport;
import ghidrarax.application.records.Reports;
import java.util.ArrayList;
import java.util.List;

/** Public, read-only entry point for Ghidra scripts using explicit guest offsets. */
public final class Queries {
    public List<FunctionReport> inspect(Program program,List<Long> offsets,TaskMonitor monitor) {
        if (offsets.isEmpty() || offsets.size()>128) {
            throw new IllegalArgumentException("Select 1–128 function addresses");
        }
        var reader=new FunctionReader();
        var space=program.getLanguage().getDefaultSpace();
        var entries=new ArrayList<FunctionReport>();
        for (long offset:offsets) {
            entries.add(reader.inspect(program,space.getAddress(offset),monitor));
        }
        return List.copyOf(entries);
    }

    public String markdown(Program program,List<Long> offsets,TaskMonitor monitor) {
        return new Reports().batch(inspect(program,offsets,monitor));
    }

    public List<Long> addresses(String text) {
        return java.util.Arrays.stream(text.strip().split("[,\\s]+"))
            .map(value->Long.parseUnsignedLong(value.replaceFirst("^0[xX]",""),16)).toList();
    }

    public FunctionReport one(Program program,String text,TaskMonitor monitor) {
        var offsets=addresses(text);
        if (offsets.size()!=1) {
            throw new IllegalArgumentException("Choose one address per program");
        }
        return inspect(program,offsets,monitor).getFirst();
    }
}
