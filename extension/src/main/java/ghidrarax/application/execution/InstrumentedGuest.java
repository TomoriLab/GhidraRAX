package ghidrarax.application.execution;

import ghidrarax.application.cpu.Watches.Touch;
import java.util.List;

public interface InstrumentedGuest extends Guest {
    record Effects(boolean monitored,int executions,int applications,List<String> writes,
            List<String> loads,List<Touch> touches) {
        public Effects(boolean monitored,int executions,int applications,List<String> writes,List<String> loads) {
            this(monitored,executions,applications,writes,loads,List.of());
        }
        public Effects {
            touches = List.copyOf(touches);
            writes = List.copyOf(writes);
            loads = List.copyOf(loads);
        }
    }
    Effects effects();
    void undoLast();
}
