package ghidrarax.application.execution;

import ghidrarax.application.execution.Model.Step;
import ghidrarax.application.execution.InstrumentedGuest.Effects;
import java.io.IOException;

public interface NativePort extends WorkerPort {
    /** Returns true when the verified batch must be published before another step. */
    boolean observed(Step step, Effects effects) throws IOException;
    void abandon(long sequence) throws IOException;
}
