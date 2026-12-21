package ghidrarax.application.records;

import ghidrarax.application.analysis.FunctionReport;
import java.util.List;
import java.util.Set;
import ghidrarax.application.execution.Model.Cell;
import java.util.HexFormat;
import java.util.Locale;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;

public final class Reports {
    public enum Section { INPUTS,TRACE,MEMORY,GRAPH,FUNCTION }

    public record Comparison(String left,FunctionReport first,String right,FunctionReport second) {}

    private static String plain(Object value) {
        return value.toString().replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
            .replace("|","&#124;").replace("\r"," ").replace("\n"," ").replace("\u0060","&#96;")
            .replace("[","&#91;").replace("]","&#93;");
    }
    private static String address(long pc) {return "0x"+HexFormat.of().toHexDigits(pc);}
    private static String bytes(List<Integer> code) {
        return code.stream().map(value->HexFormat.of().toHexDigits(value.byteValue()))
            .collect(Collectors.joining(" "));
    }
    private static String value(Cell cell) {
        return cell.name()+"="+address(cell.bits())+" / "+address(cell.known())+" "+cell.unknown();
    }
    private static String cells(List<Cell> cells) {
        return plain(cells.stream().map(Reports::value).collect(Collectors.joining(", ")));
    }

    public String markdown(Recording data,Set<Section> sections) {
        data.validate();
        var run=data.trace();
        var file=data.binary();
        var text=new StringBuilder("# ").append(plain(data.label())).append("\n\n")
            .append("Program ").append(plain(file.path())).append(" · ").append(plain(file.project()))
            .append("\n\n- Original SHA-256 ").append(plain(file.original()))
            .append("\n- Loaded SHA-256 ").append(plain(file.loaded()))
            .append("\n- Image base ").append(address(file.imageBase()))
            .append(" · ").append(plain(file.space())).append(" · ").append(plain(file.language()))
            .append("\n- Language SHA-256 ").append(plain(file.definition()))
            .append("\n- Build ").append(plain(data.build())).append("\n- Session ")
            .append(data.target().session()).append(", run ").append(run.run())
            .append(", ").append(run.confirmed()).append(" confirmed · ").append(plain(run.state()))
            .append("\n\nOnly the recorded inputs and path were observed. Other paths remain unverified.\n");
        if (sections.contains(Section.INPUTS)) {
            text.append("\n## Inputs\n\n").append(plain(file.compiler())).append("\n\n");
            if (data.initial()!=null) {
                text.append(cells(data.initial().cells())).append("\n\nSources ")
                    .append(plain(data.initial().sources())).append("\n\nCalls ")
                    .append(plain(data.initial().calls())).append("\n\nRegions ")
                    .append(plain(data.initial().regions())).append('\n');
            } else {
                text.append(plain(data.linux())).append('\n');
            }
            text.append("\nMappings ").append(plain(file.mappings())).append("\n\nRelocations ")
                .append(plain(file.relocations())).append('\n');
        }
        if (sections.contains(Section.TRACE)) {
            text.append("\n## Trace\n\n| Step | PC | Bytes | Route and rule | Reads | Writes | Evidence |\n")
                .append("| --- | --- | --- | --- | --- | --- | --- |\n");
            for (int n=0;n<run.steps().size();n++) {
                var step=run.steps().get(n);
                var note=run.notes().get(n);
                var proof=data.evidence().get(n);
                var reads=step.input().reads().stream().filter(cell->note.reads().contains(cell.name())).toList();
                text.append("| ").append(step.sequence()).append(" | ").append(address(step.input().pc()))
                    .append(" | ").append(bytes(step.input().code())).append(" | ")
                    .append(plain(step.change().route())).append(" · ").append(plain(step.change().rule()))
                    .append(" | ").append(cells(reads)).append(" | ").append(cells(step.change().writes()))
                    .append(" | ").append(plain(note.assumptions())).append(" · ").append(plain(proof))
                    .append(" · context ").append(plain(data.contexts().get(n))).append(" |\n");
            }
        }
        if (sections.contains(Section.MEMORY)) {
            text.append("\n## Memory and I/O\n\n");
            data.findings().lines().forEach(line->text.append("    ").append(line).append('\n'));
        }
        if (sections.contains(Section.FUNCTION) && data.function()!=null) {
            text.append("\n## Function\n\n").append(batch(List.of(data.function())));
            text.append("\nReferences ").append(plain(data.function().references()))
                .append("\n\nStrings ").append(plain(data.function().strings())).append('\n');
        }
        if (sections.contains(Section.GRAPH)) {
            text.append("\n## Observed edges\n\n\u0060\u0060\u0060mermaid\nflowchart LR\n");
            for (var step:run.steps()) {
                long sequence=step.sequence();
                text.append("    n").append(sequence).append("[\"#").append(sequence).append(" ")
                    .append(address(step.input().pc())).append("\"] --> ");
                if (data.linux()!=null || sequence==run.confirmed()) {
                    text.append("next").append(sequence).append("[\"Next PC ")
                        .append(address(step.change().nextPc())).append("\"]\n");
                } else {
                    text.append("n").append(sequence+1).append('\n');
                }
            }
            text.append("\u0060\u0060\u0060\n");
        }
        return text.toString();
    }

    private static String difference(String label,List<String> left,List<String> right) {
        var removed=new TreeSet<>(left);
        removed.removeAll(right);
        var added=new TreeSet<>(right);
        added.removeAll(left);
        return "\n"+label+" removed "+plain(removed)+"\n\n"+label+" added "+plain(added)+"\n";
    }

    private static List<String> memory(Recording data) {
        var latest=new TreeMap<String,String>();
        data.trace().steps().forEach(step->step.change().writes().stream()
            .filter(cell->cell.name().startsWith("ram@"))
            .forEach(cell->latest.put(cell.name(),value(cell))));
        return List.copyOf(latest.values());
    }

    public String compare(Recording left,Recording right) {
        String group=left.binary().equals(right.binary())?"Same program":"Different programs";
        var text=new StringBuilder("## ").append(group).append("\n\n")
            .append(plain(left.binary().path())).append(" → ").append(plain(right.binary().path())).append("\n\n")
            .append(left.sameRun(right)?"Same trace":"Different observations").append('\n')
            .append(difference("Memory",memory(left),memory(right)));
        int count=Math.min(left.trace().steps().size(),right.trace().steps().size());
        for (int i=0;i<count;i++) {
            var a=left.trace().steps().get(i);
            var b=right.trace().steps().get(i);
            if (!a.equals(b)) {
                text.append("\nFirst different step #").append(i+1).append("\n\n")
                    .append(address(a.input().pc())).append("  ").append(bytes(a.input().code()))
                    .append(" → ").append(address(b.input().pc())).append("  ").append(bytes(b.input().code())).append('\n');
                break;
            }
        }
        if (left.function()!=null && right.function()!=null) {
            text.append(programs(new Comparison(left.binary().path(),left.function(),right.binary().path(),right.function())));
        }
        return text.toString();
    }

    public String programs(Comparison input) {
        var a=input.first();
        var b=input.second();
        return "\n## Explicit function pair\n\n"+plain(input.left())+" → "+plain(input.right())+"\n\n"+
            batch(List.of(a,b))+difference("References",a.references(),b.references())+
            difference("Strings",a.strings(),b.strings())+difference("Variables",a.locals(),b.locals());
    }

    public String rule(Recording data,long sequence) {
        if (sequence<1 || sequence>data.trace().confirmed()) {
            throw new IllegalArgumentException("Choose one recorded step");
        }
        var step=data.trace().steps().get((int)sequence-1);
        return String.format(Locale.ROOT,
            "rule rax_%s_%d {\n  strings:\n    $sample = { %s }\n  condition:\n    $sample\n}\n",
            data.id().replace("-",""),sequence,bytes(step.input().code()));
    }

    public String batch(List<FunctionReport> entries) {
        var text=new StringBuilder("| Address | Function | Signature | Status |\n| --- | --- | --- | --- |\n");
        for (var entry:entries) {
            text.append("| ").append(address(entry.entry())).append(" | ").append(plain(entry.name()))
                .append(" | ").append(plain(entry.prototype())).append(" | ").append(plain(entry.status())).append(" |\n");
        }
        return text.toString();
    }
}
