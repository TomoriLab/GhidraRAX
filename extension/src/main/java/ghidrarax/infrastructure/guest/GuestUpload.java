package ghidrarax.infrastructure.guest;

import ghidra.program.model.listing.Program;
import ghidrarax.application.process.GuestOptions;
import ghidrarax.application.process.ProcessReport;
import ghidrarax.infrastructure.ipc.WorkerClient;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.List;

/** Both the interactive and replay paths use only original FileBytes of this Program. */
public final class GuestUpload {
    public ProcessReport load(WorkerClient worker,Program program,GuestOptions options,List<GuestOptions.Source> entries)
            throws IOException,GeneralSecurityException {
        var files=program.getMemory().getAllFileBytes();
        for (var entry:entries) {
            var file=files.get(entry.index());
            byte[] data=new byte[GuestOptions.length(file.getSize())];
            java.util.Objects.checkFromIndexSize(0,data.length,file.getOriginalBytes(0,data));
            worker.upload(entry.path(),data);
        }
        return worker.boot(entries.getFirst().path(),options);
    }
}
