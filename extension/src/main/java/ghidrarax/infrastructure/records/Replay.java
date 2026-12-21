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
        try (var worker=factory.connect()) {
            worker.open(target);
            Snapshot state;
            if (source.initial()!=null) {
                var image=source.initial();
                worker.prepare(image);
                var guest=new PcodeGuest(program,target,image);
                state=new Session(target,worker,guest).execute("run",count,()->false);
            } else {
                var settings=source.linux();
                var entries=settings.tree(program.getMemory().getAllFileBytes().size());
                state=new GuestUpload().load(worker,program,settings,entries).snapshot();
                while (state.confirmed()<count) {
                    state=worker.advance((int)Math.min(count-state.confirmed(),10_000)).snapshot();
                }
            }
            var actual=capture.recording("Replay",program,target,source.initial(),source.linux(),worker,state);
            return source.sameRun(actual);
        }
    }
}
