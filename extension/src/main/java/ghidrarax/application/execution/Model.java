package ghidrarax.application.execution;

import ghidrarax.domain.session.ProgramRevision;
import ghidrarax.domain.value.Knowledge;
import java.util.List;

/** Process-neutral inputs and read-only copies. All offsets are unsigned. */
public final class Model {
    private Model() {}

    public record Target(long session, String program, long revision, String language,
            String space, long start, long end) {
        public Target {
            new ProgramRevision(program, revision, language, space, start, end);
        }

        public boolean contains(long offset) {
            return new ProgramRevision(program, revision, language, space, start, end).contains(offset);
        }
    }

    public record Range(int start, int length, String reason) {}

    public record Cell(String name, long version, int width, long bits, long known,
            List<Range> unknown) {
        public Cell {
            unknown = List.copyOf(unknown);
            long covered = known;
            for (Range range : unknown) {
                if (!range.reason.equals("missing_input") && !range.reason.equals("arch_undefined")) {
                    throw new IllegalArgumentException("Unrecognized bit reason");
                }
                long part = Knowledge.interval(range.start, range.length, width);
                if ((part & covered) != 0) {
                    throw new IllegalArgumentException("Overlapping bit reasons");
                }
                covered |= part;
            }
            if (covered != Knowledge.mask(width) || (bits & ~known) != 0) {
                throw new IllegalArgumentException("Invalid value or incomplete mask");
            }
        }

        public static Cell constant(String name, int width, long bits) {
            return new Cell(name, 0, width, bits, Knowledge.mask(width), List.of());
        }
    }

    public record Input(long pc, List<Integer> code, List<Cell> reads) {
        public Input {
            code = List.copyOf(code);
            reads = List.copyOf(reads);
        }
    }
    public record Change(long nextPc, String route, String rule, List<Cell> writes) {
        public Change {
            writes = List.copyOf(writes);
        }
    }
    public record Read(long address,int size) {}
    public record Step(long sequence, Input input, Change change,List<Read> syntheticReads) {
        public Step {
            syntheticReads=List.copyOf(syntheticReads);
        }
        public Step(long sequence,Input input,Change change) {
            this(sequence,input,change,List.of());
        }
    }
    public record Note(long sequence,Long producer,String condition,Boolean taken,
            List<String> assumptions,long visits,List<String> reads) {
        public Note { assumptions=List.copyOf(assumptions); reads=List.copyOf(reads); }
    }
    public record Snapshot(long run, long confirmed, long version, String state, long pc,
            List<Step> steps,List<Note> notes) {
        public Snapshot(long run,long confirmed,long version,String state,long pc,List<Step> steps) {
            this(run,confirmed,version,state,pc,steps,List.of());
        }
        public Snapshot {
            notes = List.copyOf(notes);
            steps = List.copyOf(steps);
        }
    }
    public record Location(long session, long run, long sequence, String program,
            long revision, String space, long pc) {}
}
