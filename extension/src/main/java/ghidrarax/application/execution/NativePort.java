package ghidrarax.application.execution;

import ghidrarax.application.execution.Model.Step;
import ghidrarax.application.execution.InstrumentedGuest.Effects;
import java.io.IOException;

public interface NativePort extends WorkerPort {
    void observed(Step step, Effects effects) throws IOException;
    void abandon(long sequence) throws IOException;
}
