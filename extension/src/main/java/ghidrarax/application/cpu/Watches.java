package ghidrarax.application.cpu;

import ghidrarax.application.execution.Model.Step;
import java.util.ArrayList;
import java.util.List;

/** Only a durable batch receipt makes a data watchpoint visible to a caller. */
public final class Watches {
    public enum Action { EXECUTE, READ, WRITE }
    public record Rule(String space,long address,int size,Action action,boolean pause) {
        public Rule {
            if (size<=0 || Long.compareUnsigned(address+size-1,address)<0) {
                throw new IllegalArgumentException("Watch range wraps or is empty");
            }
        }
    }
    public record Touch(long address,int size,boolean write) {}
    public record Hit(long sequence,long pc,Rule rule,long address,int size) {}

    private final List<Rule> rules;
    private final List<Hit> confirmed=new ArrayList<>();
    private final List<Hit> pending=new ArrayList<>();
    private Long resume;

    public Watches(List<Rule> rules) {
        this.rules=List.copyOf(rules);
    }

    public List<Hit> hits() { return List.copyOf(confirmed); }

    private boolean observe(String space,long sequence,long pc,Action action,long address,int size) {
        boolean pause=false;
        for (Rule rule:rules) {
            if (rule.action()!=action || !rule.space().equals(space)) {
                continue;
            }
            if (Long.compareUnsigned(address-rule.address(),rule.size())<0 ||
                    Long.compareUnsigned(rule.address()-address,size)<0) {
                pending.add(new Hit(sequence,pc,rule,address,size));
                pause|=rule.pause();
            }
        }
        return pause;
    }

    public boolean before(String space,long sequence,long pc) {
        if (Long.valueOf(pc).equals(resume)) {
            resume=null;
            return false;
        }
        boolean stop=observe(space,sequence,pc,Action.EXECUTE,pc,1);
        resume=stop?pc:null;
        return stop;
    }

    public boolean after(String space,Step step,List<Touch> events) {
        boolean pause=false;
        for (Touch event:events) {
            pause|=observe(space,step.sequence(),step.input().pc(),
                event.write()?Action.WRITE:Action.READ,event.address(),event.size());
        }
        return pause;
    }

    public void confirm() {
        confirmed.addAll(pending);
        pending.clear();
    }

    public void begin() { pending.clear(); }

    public void reset() {
        begin();
        confirmed.clear();
        resume=null;
    }
}
