package ghidrarax.application.edit;

import static ghidrarax.application.edit.Review.*;
import java.util.function.BiConsumer;
import java.util.function.BiPredicate;
import java.util.function.IntSupplier;
import java.util.function.Supplier;

/** This application service runs while the adapter holds both admission and write locks. */
public record ApplyReview(Supplier<Baseline> read,IntSupplier start,
        BiConsumer<Field,Entry> write,BiPredicate<Integer,Boolean> end) {

    public Status perform(Review plan) {
        var before=read.get();
        if (!plan.baseline().equals(before)) {
            plan.reject();
            return Status.STALE;
        }
        var edits=plan.claim(before);
        if (edits.isEmpty()) {
            return Status.REJECTED;
        }
        int id=start.getAsInt();
        Status status=Status.ROLLED_BACK;
        boolean committed;
        try {
            if (before.equals(read.get())) {
                new java.util.EnumMap<>(edits).forEach(write);
                status=Status.APPLIED;
            } else {
                status=Status.STALE;
            }
        } catch (RuntimeException failed) {
            status=Status.ROLLED_BACK;
        } finally {
            committed=end.test(id,status==Status.APPLIED);
        }
        if (committed!=(status==Status.APPLIED)) {
            return Status.UNKNOWN;
        }
        return status;
    }
}
