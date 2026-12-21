package ghidrarax.application.execution;

import static ghidrarax.application.execution.Model.*;
import java.util.concurrent.atomic.AtomicReference;

/** Cancellation belongs to the current execution. History selection grants no new authority. */
public final class RunGuard {
    private enum Phase { IDLE, ACTIVE, CANCELLED }
    private final AtomicReference<Phase> phase = new AtomicReference<>(Phase.IDLE);
    private final Target target;

    public RunGuard(Target target) { this.target = target; }

    public void start() { phase.set(Phase.ACTIVE); }
    public void cancel() { phase.compareAndSet(Phase.ACTIVE,Phase.CANCELLED); }
    public void finish() { phase.set(Phase.IDLE); }
    public boolean stopped(boolean live) {
        return !live || phase.get() == Phase.CANCELLED;
    }

    public boolean stopped(boolean live,long elapsed) {
        return stopped(live) || elapsed>=5_000_000_000L;
    }

    public boolean resumeGuest(int remaining,String state,boolean live,long elapsed) {
        return remaining>0 && "Paused".equals(state) && !stopped(live,elapsed);
    }

    public boolean current(boolean owner,long revision) {
        return owner && target.revision()==revision;
    }

    public void publish(long revision,Runnable active,Runnable stale) {
        if (target.revision()==revision) {
            active.run();
        } else {
            stale.run();
        }
    }

    public boolean permitsPage(boolean live,Snapshot shown,Snapshot latest,Location selection) {
        return latest.run()==selection.run() && permits(live,shown,selection);
    }

    public boolean permits(boolean live,Snapshot snapshot,Location location) {
        return live && location.session()==target.session() && location.run()==snapshot.run()
            && location.program().equals(target.program()) && location.revision()==target.revision()
            && location.space().equals(target.space())
            && snapshot.steps().stream().anyMatch(step -> step.sequence()==location.sequence()
                && step.input().pc()==location.pc());
    }
}
