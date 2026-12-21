package ghidrarax.infrastructure.records;

import ghidra.program.model.listing.Program;
import ghidrarax.application.execution.Model.Snapshot;
import ghidrarax.application.execution.Model.Target;
import ghidrarax.application.execution.Session;
import ghidrarax.application.records.Recording;
import ghidrarax.infrastructure.analysis.TrialRunner;
import ghidrarax.infrastructure.guest.GuestUpload;
import ghidrarax.infrastructure.guest.PcodeGuest;
import java.io.IOException;
import java.security.GeneralSecurityException;

public record Replay(Capture capture,TrialRunner.Factory factory) {
    public boolean verify(Program program,String instance,Recording source)
            throws IOException,GeneralSecurityException {
        source.validate();
        if (!capture.canReplay(program,source,instance)) {
            return false;
        }
        var origin=source.target();
        var target=new Target(Math.incrementExact(origin.session()),instance,program.getModificationNumber(),
            origin.language(),origin.space(),origin.start(),origin.end());
        int count=Math.toIntExact(source.trace().confirmed());
        // A failed instruction has no row. Reaching the confirmed prefix alone leaves
        // the worker paused and cannot reproduce the original stopping condition.
        int budget=source.trace().state().startsWith("Stopped(")?count+1:count;
        try (var worker=factory.connect()) {
            worker.open(target);
            Snapshot state;
            if (source.initial()!=null) {
                var image=source.initial();
                worker.prepare(image);
                var guest=new PcodeGuest(program,target,image);
                try {
                    state=new Session(target,worker,guest).execute("run",budget,()->false);
                } catch (IOException stopped) {
                    state=worker.status();
                }
            } else {
                var settings=source.linux();
                var entries=settings.tree(program.getMemory().getAllFileBytes().size());
                state=new GuestUpload().load(worker,program,settings,entries).snapshot();
                do {
                    state=worker.advance((int)Math.min(budget-state.confirmed(),10_000)).snapshot();
                } while (state.confirmed()<budget && state.state().equals("Paused"));
            }
            var actual=capture.recording("Replay",program,target,source.initial(),source.linux(),worker,state);
            return source.sameRun(actual);
        }
    }
}
