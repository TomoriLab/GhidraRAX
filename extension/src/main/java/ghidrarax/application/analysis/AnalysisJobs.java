package ghidrarax.application.analysis;

import java.util.Optional;
import java.util.function.BooleanSupplier;
import java.util.function.LongFunction;

public final class AnalysisJobs {
    public record Key(String instance,long revision,String language,String compiler,String space,
            long entry,String rules,long millis,boolean dynamic) {}
    public record Trial(String text,boolean complete) {
        public Trial finish(boolean timeout) {
            return timeout?new Trial(text+"\nPartial · timeout",false):this;
        }
    }
    public record Result(FunctionReport report,Trial trials) {}
    public record Request(Key key,long serial,Result cached) {}

    private long generation;
    private Request pending;
    private Key key;
    private Result cached;

    /** Requests are issued and retired on the event thread. The worker only receives immutable tickets. */
    public Optional<Request> begin(Key request) {
        if (pending!=null && pending.key().equals(request)) {
            return Optional.empty();
        }
        pending=new Request(request,++generation,request.equals(key)?cached:null);
        return Optional.of(pending);
    }

    public boolean finish(Request ticket,long revision,Result result) {
        if (ticket!=pending) {
            return false;
        }
        pending=null;
        if (ticket.key().revision()!=revision || result.report().revision()!=revision) {
            reset();
            return false;
        }
        if (result.report().status().equals("Complete") && result.trials().complete()) {
            key=ticket.key();
            cached=result;
        }
        return true;
    }

    public void reset() {
        pending=null;
        key=null;
        cached=null;
    }

    public static Trial trials(boolean dynamic,BooleanSupplier expired,LongFunction<Trial> run) {
        if (!dynamic) {
            return new Trial("Static analysis only",true);
        }
        StringBuilder text=new StringBuilder("Inferred integer inputs · isolated runs\n");
        for (long input:new long[]{0,1}) {
            if (expired.getAsBoolean()) {
                return new Trial(text+"Partial · timeout",false);
            }
            var trial=run.apply(input);
            text.append(trial.text()).append('\n');
            if (!trial.complete()) {
                return new Trial(text.toString(),false);
            }
        }
        return new Trial(text.toString(),true);
    }
}
