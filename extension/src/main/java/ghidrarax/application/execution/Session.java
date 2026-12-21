package ghidrarax.application.execution;

import static ghidrarax.application.execution.Model.*;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;

public final class Session {
    private final Target target;
    private final WorkerPort worker;
    private final Guest guest;

    public Session(Target target, WorkerPort worker, Guest guest) {
        this.target = target;
        this.worker = worker;
        this.guest = guest;
    }

    public Snapshot execute(String command, int limit, BooleanSupplier cancel) throws IOException {
        return worker.status();
    }

    public static final class StorageFailure extends IOException {
        private static final long serialVersionUID = 1L;
    }
}
