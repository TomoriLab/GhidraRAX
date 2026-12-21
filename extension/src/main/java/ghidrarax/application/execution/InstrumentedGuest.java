package ghidrarax.application.execution;

import java.util.List;

public interface InstrumentedGuest extends Guest {
    record Effects(boolean monitored,int executions,int applications,List<String> writes,List<String> loads) {
        public Effects {
            writes = List.copyOf(writes);
            loads = List.copyOf(loads);
        }
    }
    Effects effects();
    void undoLast();
}
