package ghidrarax.application.execution;

import static ghidrarax.application.execution.Model.*;

import ghidrarax.application.cpu.Watches;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;

public final class Session {
    private final Target target;
    private final WorkerPort worker;
    private final Guest guest;
    private final LongSupplier clock;
    private static final long TIME_LIMIT = 5_000_000_000L;
    private static final int BATCH = 32;

    public Session(Target target, WorkerPort worker, Guest guest) {
        this(target,worker,guest,System::nanoTime);
    }

    Session(Target target, WorkerPort worker, Guest guest, LongSupplier clock) {
        this.clock = clock;
        this.target = target;
        this.worker = worker;
        this.guest = guest;
    }

    public Snapshot execute(String command,int limit,BooleanSupplier cancel) throws IOException {
        return execute(command,limit,cancel,new Watches(List.of()));
    }

    public Snapshot execute(String command,int limit,BooleanSupplier cancel,Watches watches)
            throws IOException {
        watches.begin();
        if (limit < 1) {
            throw new IllegalArgumentException("Positive step budget required");
        }
        Snapshot start = worker.request(command);
        if (command.equals("reset") || command.equals("rerun")) {
            guest.reset();
            watches.reset();
            if (command.equals("reset")) {
                return start;
            }
        }
        long started=clock.getAsLong();
        int budget = command.equals("step") ? 1 : Math.min(500_000,limit);
        long through=start.confirmed();
        List<Step> pending = new ArrayList<>();
        long version = start.version();
        String stop = null;
        boolean full=false;
        for (int i = 0; i < budget; i++) {
            if (full || pending.size()==BATCH) {
                publish(pending,version,through,null,watches);
                Snapshot checkpoint=worker.status();
                version=checkpoint.version();
                through=checkpoint.confirmed();
                pending.clear();
                full=false;
            }
            if (clock.getAsLong()-started>=TIME_LIMIT) {
                stop="limit";
                break;
            }
            Step tentative = null;
            try {
                if (cancel.getAsBoolean()) {
                    version = worker.request("cancel").version();
                    stop = "cancelled";
                    break;
                }
                long sequence = start.confirmed() + i + 1;
                if (watches.before(target.space(),sequence,guest.pc())) {
                    stop="watchpoint";
                    break;
                }
                Input input = guest.read();
                Step proposed = worker.decide(sequence, input);
                if (proposed.sequence() != sequence || !input.equals(proposed.input())) {
                    throw new IOException("Decision does not match pending input");
                }
                tentative = proposed;
                Step observed = guest.apply(proposed);
                if (!proposed.equals(observed)) {
                    throw new IOException("Guest readback mismatch");
                }
                boolean pause=false;
                if (guest instanceof InstrumentedGuest nativeGuest) {
                    if (cancel.getAsBoolean()) {
                        nativeGuest.undoLast();
                        version = worker.request("cancel").version();
                        stop = "cancelled";
                        break;
                    }
                    var effects=nativeGuest.effects();
                    full=((NativePort) worker).observed(observed,effects);
                    pause=watches.after(target.space(),observed,effects.touches());
                } else {
                    worker.applied(observed);
                }
                tentative = null;
                pending.add(observed);
                if (!target.contains(guest.pc())) {
                    stop = "complete";
                    break;
                }
                if (pause) {
                    stop="watchpoint";
                    break;
                }
            } catch (IOException failure) {
                if (guest instanceof InstrumentedGuest execution) {
                    if (tentative != null) {
                        execution.undoLast();
                        ((NativePort) worker).abandon(tentative.sequence());
                    }
                    if (!pending.isEmpty()) {
                        publish(pending,version,through,null,watches);
                    }
                    worker.end(stopReason(failure.getMessage()));
                } else {
                    guest.rollback();
                }
                throw failure;
            }
        }
        if (pending.isEmpty()) {
            worker.end(stop);
            watches.confirm();
        } else {
            if (stop == null && !command.equals("step")) {
                stop = "limit";
            }
            publish(pending,version,through,stop,watches);
        }
        return worker.status();
    }

    private static String stopReason(String reason) {
        return switch (reason) {
            case "Stopped(MissingInput)" -> "missing_input";
            case "Stopped(UndefinedDependency)" -> "undefined_dependency";
            case "Stopped(Unsupported)" -> "unsupported";
            case "Stopped(Limit)" -> "limit";
            case "Guest readback mismatch", "Stopped(SemanticMismatch)" -> "semantic_mismatch";
            default -> "fault";
        };
    }

    private void publish(List<Step> pending,long version,long confirmed,String stop,Watches watches)
            throws IOException {
        try {
            worker.save(version,pending,stop);
        } catch (StorageFailure rejected) {
            guest.rollback();
            worker.restored(guest.pc(),confirmed);
            throw rejected;
        } catch (SocketTimeoutException lost) {
            // An absent receipt cannot authorize another application of the batch.
            worker.query(pending.getFirst().sequence(),pending.getLast().sequence());
        }
        guest.confirm();
        watches.confirm();
    }

    public static final class StorageFailure extends IOException {
        private static final long serialVersionUID = 1L;
    }
}
