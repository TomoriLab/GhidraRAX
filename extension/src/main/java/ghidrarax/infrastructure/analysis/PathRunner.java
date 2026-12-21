package ghidrarax.infrastructure.analysis;

import ghidra.program.model.listing.Program;
import ghidrarax.application.cpu.CpuImage;
import ghidrarax.application.execution.Model.Snapshot;
import ghidrarax.application.execution.Model.Target;
import ghidrarax.infrastructure.ipc.WorkerClient;
import ghidrarax.infrastructure.guest.PcodeGuest;
import ghidrarax.application.execution.Model.Cell;
import ghidrarax.application.execution.Session;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.io.IOException;
import java.util.function.BooleanSupplier;

public final class PathRunner {
    private final TrialRunner.Factory factory;
    public PathRunner(TrialRunner.Factory factory) {this.factory=factory;}

    public String compare(Program program,Target target,CpuImage config,WorkerClient worker,Snapshot trace,
            String register,long first,int count,BooleanSupplier cancel) throws IOException {
        if (program.getModificationNumber()!=target.revision()) {
            throw new IllegalArgumentException("The Program changed. Start another run.");
        }
        if (!config.calls().isEmpty()) {
            throw new IllegalArgumentException("Path trials require a run without call interception.");
        }
        if (trace.steps().isEmpty() || trace.confirmed()!=trace.steps().size()) {
            throw new IllegalArgumentException("Use a confirmed prefix of 1–64 steps.");
        }
        var analysis=worker.paths(program,target,trace,register,first,count);
        var result=new StringBuilder(register).append("   ").append(count).append(" candidates from 0x")
            .append(Long.toHexString(first)).append("   through #").append(analysis.through()).append('\n');
        for (var claim:analysis.claims()) {
            if (cancel.getAsBoolean()) {
                return result+"Cancelled · partial";
            }
            result.append('#').append(claim.sequence()).append("   0x").append(Long.toHexString(claim.pc()))
                .append(" → 0x").append(Long.toHexString(claim.observed())).append("   observed\n  ")
                .append(claim.expression()).append(claim.dependent()?" · depends on "+register:" · independent").append('\n');
            var candidate=claim.alternative();
            if (candidate==null) {
                result.append("  Unresolved · no alternative in this sample\n");
                continue;
            }
            var entry=trace.steps().getFirst().input();
            var inputs=new ArrayList<>(entry.reads());
            inputs.replaceAll(cell->cell.name().equals(register)?Cell.constant(register,64,candidate.input()):cell);
            var sources=new LinkedHashMap<>(config.sources());
            sources.put(register,"inferred");
            var image=new CpuImage(entry.pc(),inputs,config.regions(),config.calls(),sources,
                config.userMode(),config.function(),config.limit());
            try (var test=factory.connect()) {
                test.open(target);
                test.prepare(image);
                var guest=new PcodeGuest(program,target,image);
                var run=new Session(target,test,guest).execute("run",(int)claim.sequence(),cancel);
                boolean match=analysis.verifies(trace,claim,run);
                result.append(match?"  Verified  ":"  Replay differs  ").append(register).append(" = 0x")
                    .append(Long.toHexString(candidate.input())).append(" → 0x")
                    .append(Long.toHexString(candidate.destination())).append(" (inferred)\n");
            } catch (IOException failed) {
                result.append("  Unresolved · ").append(failed.getMessage()).append('\n');
            }
        }
        if (!analysis.stopped().isEmpty()) {
            result.append("Partial · ").append(analysis.stopped()).append('\n');
        }
        return result.toString();
    }
}
