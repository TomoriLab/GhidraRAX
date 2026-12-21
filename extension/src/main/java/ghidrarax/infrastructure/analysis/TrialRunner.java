package ghidrarax.infrastructure.analysis;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import ghidrarax.application.analysis.AnalysisJobs.Trial;
import ghidrarax.application.execution.Model.Target;
import ghidrarax.application.execution.Session;
import ghidrarax.infrastructure.guest.PcodeGuest;
import ghidrarax.infrastructure.guest.Scope;
import ghidrarax.infrastructure.ipc.WorkerClient;
import java.io.IOException;
import java.util.List;

/** The supplied factory creates a fresh worker, with no reference to the interactive run. */
public final class TrialRunner {
    @FunctionalInterface public interface Factory {
        WorkerClient connect() throws IOException;
    }

    private final Factory factory;

    public TrialRunner(Factory factory) {this.factory=factory;}

    public Trial run(String instance,Program program,Address cursor,long input,TaskMonitor monitor) {
        String label="Arg 1 = "+input+" (inferred)   ";
        try {
            var scope=Scope.function(program,cursor);
            var target=new Target(1,instance,program.getModificationNumber(),program.getLanguageID().toString(),
                scope.start().getAddressSpace().getName(),scope.start().getOffset(),scope.end().getOffset());
            var frame=scope.abi().entry(target,List.of(input),"inferred");
            var image=new ghidrarax.application.cpu.CpuImage(frame.pc(),frame.cells(),frame.regions(),
                scope.calls(),frame.sources(),frame.userMode(),true,frame.limit());
            try (var worker=factory.connect()) {
                worker.open(target);
                worker.prepare(image);
                var guest=new PcodeGuest(program,target,image);
                var session=new Session(target,worker,guest);
                var result=session.execute("run",64,monitor::isCancelled);
                var summary=new StringBuilder(label).append(result.state()).append("   PC 0x")
                    .append(Long.toHexString(result.pc())).append("   ").append(result.confirmed())
                    .append(" steps\n");
                for (var note:result.notes()) {
                    if (note.condition()!=null) {
                        summary.append("  #").append(note.sequence()).append("   ").append(note.condition())
                            .append(" = ").append(note.taken()).append("   ").append(note.assumptions()).append('\n');
                    }
                }
                return new Trial(summary+worker.memory(),result.state().equals("Stopped(Complete)"));
            }
        } catch (IOException | RuntimeException failed) {
            return new Trial(label+"Partial · "+failed.getMessage(),false);
        }
    }
}
