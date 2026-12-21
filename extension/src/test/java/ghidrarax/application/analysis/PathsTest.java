package ghidrarax.application.analysis;

import static ghidrarax.application.execution.Model.*;
import static ghidrarax.application.analysis.Paths.*;
import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import org.junit.jupiter.api.Test;

public final class PathsTest {
    private static Step row(long seq,long pc,int code,long next) {
        return new Step(seq,new Input(pc,List.of(code),List.of()),new Change(next,"ghidra","jump",List.of()));
    }
    private static Snapshot trace(Step... steps) {
        return new Snapshot(2,steps.length,4,"Paused",steps[steps.length-1].change().nextPc(),List.of(steps));
    }

    @Test public void verifiedRequiresTheWholePrefixAndExactDecision() {
        var first=row(1,4,1,8);
        var second=row(2,8,2,12);
        var last=row(2,8,2,16);
        var proof=new Claim(2,8,12,"input",true,new Alternative(3,16));
        var scope=new Paths(2,"",List.of(proof));
        var base=trace(first,second);
        assertTrue(scope.verifies(base,proof,trace(first,last)),"exact replay");
        for (var replay:List.of(trace(first,second),trace(first),trace(row(1,4,1,9),last),
            trace(row(1,5,1,8),last),trace(first,row(2,8,3,16)),trace(first,row(7,8,2,16)))) {
            assertFalse(scope.verifies(base,proof,replay));
        }
        var correct=trace(first,last);
        assertFalse(scope.verifies(trace(first),proof,correct));
        for (var changed:List.of(new Claim(0,8,12,"in",true,proof.alternative()),
            new Claim(2,8,12,"input",false,null),new Claim(2,4,12,"input",true,proof.alternative()),
            new Claim(2,8,8,"input",true,proof.alternative()),new Claim(2,8,12,"input",true,new Alternative(3,12)))) {
            assertFalse(scope.verifies(base,changed,correct));
        }
    }
}
