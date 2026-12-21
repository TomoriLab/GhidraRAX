package ghidrarax.application.execution;

import static ghidrarax.application.execution.Model.*;

import java.io.IOException;
import java.util.List;

public interface WorkerPort extends AutoCloseable {
    Snapshot open(Target target) throws IOException;
    Snapshot request(String command) throws IOException;
    Step decide(long sequence, Input input) throws IOException;
    void applied(Step step) throws IOException;
    void save(long version, List<Step> steps, String stop) throws IOException;
    void query(long first, long last) throws IOException;
    void restored(long pc, long through) throws IOException;
    void end(String reason) throws IOException;
    Snapshot status() throws IOException;
    void inspect() throws IOException;
    void invalidate() throws IOException;
    @Override void close();
}
