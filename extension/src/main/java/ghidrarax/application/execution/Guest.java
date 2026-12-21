package ghidrarax.application.execution;

import static ghidrarax.application.execution.Model.*;

import java.io.IOException;

/** One undo point per instruction, retained until a durable batch receipt arrives. */
public interface Guest {
    long pc();
    Input read() throws IOException;
    Step apply(Step step) throws IOException;
    void rollback();
    void confirm();
    void reset();
}
