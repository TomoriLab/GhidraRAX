package ghidrarax.application.analysis;

import ghidrarax.application.execution.Model.Snapshot;
import java.util.List;

public record Paths(long through,String stopped,List<Claim> claims) {
    public record Alternative(long input,long destination) {}
    public record Claim(long sequence,long pc,long observed,String expression,
            boolean dependent,Alternative alternative) {}
    public Paths {claims=List.copyOf(claims);}

    public boolean verifies(Snapshot before,Claim claim,Snapshot replay) {
        long size=claim.sequence();
        var alternative=claim.alternative();
        if (alternative==null || size<1 || before.steps().size()<size || replay.steps().size()!=size) {
            return false;
        }
        for (int i=0;i<size;i++) {
            var original=before.steps().get(i);
            var tested=replay.steps().get(i);
            if (original.sequence()!=tested.sequence() || original.input().pc()!=tested.input().pc() ||
                    !original.input().code().equals(tested.input().code())) {
                return false;
            }
            if (i+1<size && original.change().nextPc()!=tested.change().nextPc()) {
                return false;
            }
        }
        var last=before.steps().get((int)size-1);
        return last.input().pc()==claim.pc() && last.change().nextPc()==claim.observed()
            && alternative.destination()!=claim.observed() &&
            replay.steps().getLast().change().nextPc()==alternative.destination();
    }
}
