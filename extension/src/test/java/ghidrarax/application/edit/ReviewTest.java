package ghidrarax.application.edit;

import static ghidrarax.application.edit.Review.*;
import static org.junit.jupiter.api.Assertions.*;
import java.util.List;
import ghidrarax.application.execution.Model.*;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

public final class ReviewTest {
    private static final Map<Field,String> EDITS=Map.of(Field.NAME,"sample",Field.COMMENT,"new");
    private static final Set<Field> ALL=EDITS.keySet();
    private static Source source(Kind kind,boolean known,boolean verified,List<String> assumptions) {
        return new Source(kind,7,3,5,4096,"31c0","xor.eax.self",assumptions,known,verified);
    }
    private static Baseline base(long revision,Source proof) {
        return new Baseline("object",revision,"ram",4096,"old","before","int",proof);
    }

    @Test public void approvalBindsTheExactProgramEvidenceAndSelectedValues() {
        var direct=source(Kind.DIRECT,true,true,List.of());
        var original=base(1,direct);
        var review=new Review(original,EDITS);
        assertTrue(review.approve(original,EDITS,Set.of(Field.NAME),Set.of()),"approved subset");
        assertEquals(original,review.baseline());
        assertEquals(new Entry("before","new"),review.diff().get(Field.COMMENT));
        assertEquals(Map.of(Field.NAME,new Entry("old","sample")),review.claim(original));
        assertTrue(review.claim(original).isEmpty());
        assertFalse(review.approve(original,EDITS,ALL,ALL));
        var unapproved=new Review(original,EDITS);
        assertTrue(unapproved.claim(original).isEmpty());
        unapproved.reject();
        assertFalse(unapproved.approve(original,EDITS,ALL,ALL));
        assertTrue(new Review(original,Map.of(Field.NAME,"old")).diff().isEmpty());
        assertFalse(new Review(original,EDITS).approve(original,EDITS,Set.of(),ALL));
        assertFalse(new Review(original,EDITS).approve(original,EDITS,Set.of(Field.RETURN_TYPE),ALL));
        assertFalse(new Review(original,EDITS).approve(original,Map.of(Field.NAME,"changed"),ALL,ALL));
        assertFalse(new Review(original,EDITS).approve(base(2,direct),EDITS,ALL,ALL));
        for (var altered:List.of(base(2,direct),
                base(1,source(Kind.HYPOTHESIS,true,true,List.of())),
                base(1,source(Kind.DIRECT,true,true,List.of("stub"))),
                base(1,new Source(Kind.DIRECT,7,3,5,4096,"31c1","xor.eax.self",List.of(),true,true)),
                base(1,new Source(Kind.DIRECT,7,3,5,4096,"31c0","new-rule",List.of(),true,true)))) {
            var candidate=new Review(original,EDITS);
            assertTrue(candidate.approve(original,EDITS,ALL,ALL));
            assertTrue(candidate.claim(altered).isEmpty());
            assertTrue(candidate.claim(original).isEmpty());
        }
    }

    @Test public void observedEvidenceRequiresTheLiveStepAndEveryConsumedValue() {
        var target=new Target(2,"original",3,"x86:LE:64:default","ram",4096,4108);
        var location=new Location(2,7,8,"original",3,"ram",4096);
        var unknown=new Cell("RAX",0,64,0,0,List.of(new Range(0,64,"missing_input")));
        var input=new Input(4096,List.of(0x31,0xc0),List.of(unknown));
        var first=new Step(7,input,new Change(4096,"ghidra","NOP",List.of()));
        var discard=new Note(7,null,null,null,List.of(),1,List.of());
        for (int state:List.of(0,1,2)) {
            var output=state==0?unknown:Cell.constant("RAX",64,1);
            var step=new Step(8,input,new Change(4098,"synthesized","xor.eax.self",List.of(output)));
            var note=new Note(8,null,null,null,List.of("manual"),1,state==1?List.of("RAX"):List.of());
            var snapshot=new Snapshot(7,8,3,"Paused",4098,List.of(first,step),List.of(discard,note));
            var proof=Review.observed(target,snapshot,location,true);
            assertEquals("31c0",proof.bytes(),"observed bytes");
            assertEquals(state==2,proof.known());
            assertEquals(8,proof.sequence());
            assertEquals(note.assumptions(),proof.assumptions());
            assertThrows(IllegalArgumentException.class,()->
                Review.observed(target,snapshot,location,false));
        }
    }

    @Test public void rechecksAfterAdmissionAndRequiresAConfirmedCommit() {
        var proof=source(Kind.DIRECT,true,true,List.of());
        var original=base(1,proof);
        for (int scenario:List.of(0,1,2,3)) {
            var plan=new Review(original,EDITS);
            assertTrue(plan.approve(original,EDITS,ALL,ALL));
            var reads=new java.util.concurrent.atomic.AtomicInteger();
            var ends=new java.util.concurrent.atomic.AtomicInteger();
            var transaction=new ApplyReview(()->scenario==0&&reads.getAndIncrement()>0?
                base(2,proof):original,()->78,(field,edit)->{
                    if (scenario==2) {
                        throw new IllegalArgumentException("failed mid-bundle");
                    }
                },(id,commit)->{
                    assertEquals(78,id);
                    ends.incrementAndGet();
                    assertEquals(scenario==1||scenario==3,commit);
                    return scenario==3;
                });
            var expected=List.of(Status.STALE,Status.UNKNOWN,Status.ROLLED_BACK,Status.APPLIED);
            assertEquals(expected.get(scenario),transaction.perform(plan));
            assertEquals(1,ends.get());
            assertTrue(plan.claim(original).isEmpty());
        }
    }

    @Test public void missingProofOrUnacknowledgedAssumptionsNeverAuthorizeWrites() {
        for (var proof:List.of(source(Kind.OBSERVED,false,true,List.of()),
            source(Kind.DIRECT,true,false,List.of()),new Source(Kind.DIRECT,0,0,0,0,"","r",List.of(),true,true),
            new Source(Kind.DIRECT,0,0,0,0,"ab","",List.of(),true,true),
            new Source(Kind.OBSERVED,1,2,0,0,"ab","r",List.of(),true,true),
            new Source(Kind.DERIVED,0,1,3,0,"ab","r",List.of(),true,true),
            new Source(Kind.OBSERVED,1,0,3,0,"ab","r",List.of(),true,true))) {
            var original=base(1,proof);
            assertFalse(new Review(original,EDITS).approve(original,EDITS,ALL,ALL));
        }
        for (var proof:List.of(source(Kind.OBSERVED,true,true,List.of("input")),
                source(Kind.DERIVED,true,true,List.of("stub")),source(Kind.HYPOTHESIS,true,true,List.of()))) {
            var initial=base(3,proof);
            var review=new Review(initial,EDITS);
            assertFalse(review.approve(initial,EDITS,ALL,Set.of(Field.COMMENT)));
            assertTrue(new Review(initial,EDITS).approve(initial,EDITS,ALL,ALL));
        }
    }
}
