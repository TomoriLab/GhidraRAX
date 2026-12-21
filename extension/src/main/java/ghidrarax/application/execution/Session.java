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
        if (limit < 1) {
            throw new IllegalArgumentException("Positive step budget required");
        }
        Snapshot start = worker.request(command);
        if (command.equals("reset") || command.equals("rerun")) {
            guest.reset();
            if (command.equals("reset")) {
                return start;
            }
        }
        int budget = command.equals("step") ? 1 : limit;
        List<Step> pending = new ArrayList<>();
        long version = start.version();
        String stop = null;
        try {
            for (int i = 0; i < budget; i++) {
                if (cancel.getAsBoolean()) {
                    version = worker.request("cancel").version();
                    stop = "cancelled";
                    break;
                }
                Input input = guest.read();
                long sequence = start.confirmed() + i + 1;
                Step proposed = worker.decide(sequence, input);
                if (proposed.sequence() != sequence || !input.equals(proposed.input())) {
                    throw new IOException("Decision does not match pending input");
                }
                Step observed = guest.apply(proposed);
                if (!proposed.equals(observed)) {
                    throw new IOException("Guest readback mismatch");
                }
                worker.applied(observed);
                pending.add(observed);
                if (!target.contains(guest.pc())) {
                    stop = "complete";
                    break;
                }
            }
        } catch (IOException failure) {
            guest.rollback();
            throw failure;
        }
        if (pending.isEmpty()) {
            worker.end(stop);
        } else {
            if (stop == null && !command.equals("step")) {
                stop = "limit";
            }
            try {
                worker.save(version, pending, stop);
            } catch (StorageFailure rejected) {
                guest.rollback();
                worker.restored(guest.pc(), start.confirmed());
                throw rejected;
            } catch (SocketTimeoutException lost) {
                // An absent receipt cannot authorize another application of the batch.
                worker.query(pending.getFirst().sequence(), pending.getLast().sequence());
            }
            guest.confirm();
        }
        return worker.status();
    }

    public static final class StorageFailure extends IOException {
        private static final long serialVersionUID = 1L;
    }
}
