package ghidrarax.infrastructure.guest;

import static ghidrarax.application.execution.Model.*;
import ghidrarax.application.execution.Guest;
import java.io.IOException;
import java.util.List;

/** Isolated integration input. It never interprets a byte from a Program. */
public final class FixtureGuest implements Guest {
    private final Input initial;
    private Input saved;
    private Input current;

    public FixtureGuest(Target target) {
        boolean arm = target.language().equals("AARCH64:LE:64:v8A");
        initial = new Input(target.start(), List.of(), List.of(
            Cell.constant(arm ? "W0" : "EAX",32,0x55),
            Cell.constant(arm ? "W1" : "ECX",32,0x33)));
        reset();
    }

    @Override public long pc() { return current.pc(); }
    @Override public Input read() { return current; }

    @Override public Step apply(Step step) throws IOException {
        if (!current.equals(step.input()) || !step.change().route().equals("fixture")) {
            throw new IOException("Wrong input or route for fixture");
        }
        var delta = step.change();
        var left = delta.writes().getFirst();
        current = new Input(delta.nextPc(),List.of(),List.of(left,current.reads().getLast()));
        return new Step(step.sequence(),step.input(),new Change(current.pc(),delta.route(),
            delta.rule(),List.of(current.reads().getFirst())));
    }

    @Override public void rollback() { current = saved; }
    @Override public void confirm() { saved = current; }
    @Override public void reset() { saved = initial; current = initial; }
}
