package ghidrarax.application.edit;

import ghidrarax.domain.change.ChangeSet;
import ghidrarax.application.execution.Model.*;
import ghidrarax.application.execution.RunGuard;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class Review {
    public enum Field { NAME, COMMENT, RETURN_TYPE }
    public enum Kind { DIRECT, OBSERVED, DERIVED, HYPOTHESIS }
    public enum Status { APPLIED, REJECTED, PREVIEW_ONLY, BUSY, STALE, ROLLED_BACK, UNKNOWN }

    public record Source(Kind kind,long session,long run,long sequence,long address,String bytes,
            String rule,List<String> assumptions,boolean known,boolean verified) {
        public Source {assumptions=List.copyOf(assumptions);}
    }

    public record Baseline(String instance,long revision,String space,long entry,String name,
            String comment,String type,Source source) {}
    public record Entry(String before,String after) {}

    public static Source observed(Target target,Snapshot snapshot,Location location,boolean current) {
        if (!new RunGuard(target).permits(current,snapshot,location)) {
            throw new IllegalArgumentException("The selected run or step changed");
        }
        var row=snapshot.steps().stream().filter(step->step.sequence()==location.sequence())
            .findFirst().orElseThrow();
        var note=snapshot.notes().stream().filter(item->item.sequence()==location.sequence())
            .findFirst().orElseThrow();
        var bytes=new StringBuilder();
        row.input().code().forEach(value->bytes.append(java.util.HexFormat.of().toHexDigits(value.byteValue())));
        boolean known=row.change().writes().stream().allMatch(cell->cell.unknown().isEmpty()) &&
            row.input().reads().stream().filter(cell->note.reads().contains(cell.name()))
                .allMatch(cell->cell.unknown().isEmpty());
        return new Source(Kind.OBSERVED,target.session(),snapshot.run(),row.sequence(),
            row.input().pc(),bytes.toString(),row.change().rule(),note.assumptions(),known,true);
    }

    private final Baseline initial;
    private final Map<Field,Entry> proposed;
    private final ChangeSet<Baseline,Field,Entry> changes;

    public Review(Baseline initial, Map<Field,String> replacements) {
        this.initial=initial;
        this.proposed=diff(replacements);
        var proof=initial.source();
        boolean trace=proof.kind()==Kind.OBSERVED || proof.kind()==Kind.DERIVED;
        boolean eligible=proof.known() && proof.verified() && !proof.rule().isBlank()
            && proof.bytes().matches("(?:[0-9a-f]{2}){1,15}") &&
            (!trace || (proof.session()>0 && proof.run()>0 && proof.sequence()>0));
        changes=new ChangeSet<>(initial,proposed,eligible,
            proof.kind()==Kind.HYPOTHESIS || !proof.assumptions().isEmpty());
    }

    private Map<Field,Entry> diff(Map<Field,String> values) {
        var edits=new java.util.EnumMap<Field,Entry>(Field.class);
        values.forEach((field,text)->{
            String old=switch (field) {
                case NAME -> initial.name();
                case COMMENT -> initial.comment();
                case RETURN_TYPE -> initial.type();
            };
            if (!text.equals(old)) {
                edits.put(field,new Entry(old,text));
            }
        });
        return Map.copyOf(edits);
    }

    public Baseline baseline() {return initial;}
    public Map<Field,Entry> diff() {return proposed;}
    public boolean approve(Baseline current,Map<Field,String> visible,Set<Field> selected,Set<Field> acknowledged) {
        return changes.approve(current,diff(visible),Set.copyOf(selected),Set.copyOf(acknowledged));
    }
    public Map<Field,Entry> claim(Baseline current) {return changes.claim(current);}
    public void reject() {changes.reject();}
}
