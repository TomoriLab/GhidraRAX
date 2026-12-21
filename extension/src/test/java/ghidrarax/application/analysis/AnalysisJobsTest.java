package ghidrarax.application.analysis;

import static ghidrarax.application.analysis.AnalysisJobs.*;
import static org.junit.jupiter.api.Assertions.*;
import java.util.List;
import java.util.ArrayList;
import org.junit.jupiter.api.Test;

public final class AnalysisJobsTest {
    private static Key key(String instance,long revision) {
        return new Key(instance,revision,"AARCH64:LE:64:v8A","default","ram",4096,"v1",500,true);
    }
    private static Result result(long revision,String status,boolean complete) {
        var report=new FunctionReport(revision,"ram",4096,"demo","",List.of(),List.of(),List.of(),
            List.of(),List.of(),List.of(),"",status);
        return new Result(report,new Trial("0,1",complete));
    }

    @Test public void staleOrPartialJobsNeverSatisfyTheNextRequest() {
        var jobs=new AnalysisJobs();
        var a=key("program",9);
        var other=key("other",9);
        var first=jobs.begin(a).orElseThrow();
        assertTrue(jobs.begin(a).isEmpty(),"single analysis");
        var current=jobs.begin(other).orElseThrow();
        assertFalse(jobs.finish(first,9,result(9,"Complete",true)));
        assertTrue(jobs.finish(current,9,result(9,"Partial",true)));
        var later=jobs.begin(other).orElseThrow();
        assertNull(later.cached());
        assertTrue(jobs.finish(later,9,result(9,"Complete",false)));
        later=jobs.begin(other).orElseThrow();
        assertNull(later.cached());
        var good=result(9,"Complete",true);
        assertTrue(jobs.finish(later,9,good));
        var cached=jobs.begin(other).orElseThrow();
        assertEquals(good,cached.cached());
        assertTrue(jobs.finish(cached,9,good));
        var next=jobs.begin(key("other",10)).orElseThrow();
        assertNull(next.cached());
        assertFalse(jobs.finish(next,11,result(10,"Complete",true)));
        var inconsistent=jobs.begin(a).orElseThrow();
        assertFalse(jobs.finish(inconsistent,9,result(10,"Complete",true)));
        var abandoned=jobs.begin(a).orElseThrow();
        jobs.reset();
        assertFalse(jobs.finish(abandoned,9,good));
        assertNull(jobs.begin(other).orElseThrow().cached());
    }

    @Test public void aSingleBudgetIsSharedWithAllInputs() {
        var actual=new ArrayList<Long>();
        java.util.function.LongFunction<Trial> run=argument->{
            actual.add(argument);
            return new Trial("tested "+argument,true);
        };
        var only=trials(false,()->false,run);
        assertTrue(only.text().contains("Static"));
        assertTrue(only.finish(true).text().contains("timeout"));
        assertFalse(only.finish(true).complete());
        assertEquals(only,only.finish(false));
        assertTrue(actual.isEmpty());
        assertTrue(trials(true,()->true,run).text().contains("timeout"));
        assertTrue(actual.isEmpty());
        var timed=trials(true,()->actual.size()==1,run);
        assertEquals(List.of(0L),actual);
        assertFalse(timed.complete());
        assertTrue(timed.text().contains("tested 0"));
        actual.clear();
        assertTrue(trials(true,()->false,run).complete());
        assertEquals(List.of(0L,1L),actual);
        assertFalse(trials(true,()->false,value->new Trial("unknown ABI",false)).complete());
    }
}
