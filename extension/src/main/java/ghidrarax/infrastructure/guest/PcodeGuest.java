package ghidrarax.infrastructure.guest;

import static ghidrarax.application.execution.Model.*;

import ghidra.app.util.PseudoDisassembler;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.util.exception.UsrException;
import ghidra.program.model.listing.Program;
import ghidrarax.application.execution.InstrumentedGuest;
import ghidrarax.application.cpu.CpuImage;
import ghidrarax.application.cpu.MemoryWords;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.IntStream;

/** A single-instruction emulator is rebuilt from immutable guest checkpoints.
 * Program memory is read only. Failed instructions cannot publish partial stores. */
public final class PcodeGuest implements InstrumentedGuest {
    private record State(long pc,List<Cell> cells,Map<String,String> sources) {}
    private final CpuImage configuration;

    private static final Map<String,String> FLAGS=Map.of("N","NG","Z","ZR","C","CY","V","OV");
    private final Program program;
    private final Target target;
    private final boolean arm;
    private final State initial;
    private State current;
    private State prior;
    private State saved;
    private Effects effects;

    public PcodeGuest(Program program, Target target, List<Cell> seeds) {
        this(program,target,CpuImage.initial(target,seeds));
    }

    public PcodeGuest(Program program,Target target,CpuImage image) {
        configuration=image;
        this.program=program;
        this.target=target;
        arm=target.language().equals("AARCH64:LE:64:v8A");
        Map<String,Cell> cells=new LinkedHashMap<>();
        String stack=arm ? "SP" : "RSP";
        cells.put(stack,Cell.constant(stack,64,0x70000000L));
        List<String> general=arm ? java.util.stream.IntStream.rangeClosed(0,30)
                .mapToObj(i->"X"+i).toList()
            : List.of("RAX","RCX","RDX","RBX","RBP","RSI","RDI",
                "R8","R9","R10","R11","R12","R13","R14","R15");
        for (String name : general) {
            cells.put(name,new Cell(name,0,64,0,0,List.of(new Range(0,64,"missing_input"))));
        }
        for (Cell seed : image.cells()) {
            cells.put(seed.name(),seed);
        }
        initial=new State(image.pc(),List.copyOf(cells.values()),image.sources());
        reset();
    }

    public CpuImage entry() {return configuration;}

    public CpuImage entryState() {
        return new CpuImage(initial.pc,initial.cells,configuration.regions(),configuration.calls(),
            initial.sources,configuration.userMode(),configuration.function(),configuration.limit());
    }

    public CpuImage image() {
        return new CpuImage(saved.pc,saved.cells,configuration.regions(),configuration.calls(),
            saved.sources,configuration.userMode(),configuration.function(),configuration.limit());
    }

    @Override public long pc() { return current.pc; }
    @Override public Effects effects() { return effects; }
    @Override public void confirm() { saved=current; }
    @Override public void rollback() { current=saved; }
    @Override public void undoLast() { current=prior; }
    @Override public void reset() { saved=initial; prior=initial; current=initial; }

    private Address address(long offset) {
        return program.getAddressFactory().getAddressSpace(target.space()).getAddress(offset);
    }

    private Register register(String name) {
        return resolve(program,arm,name);
    }

    public static Register resolve(Program program,boolean arm,String name) {
        String alias=arm ? FLAGS.getOrDefault(name,name.toLowerCase(Locale.ROOT)) : name;
        return program.getLanguage().getRegister(alias);
    }

    @Override public Input read() throws IOException {
        if (program.getModificationNumber()!=target.revision()) {
            throw new IOException("Stale program");
        }
        if (!arm) {
            var context=program.getProgramContext();
            for (var field:Map.of("longMode",1,"opsize",1,"addrsize",2,"rexprefix",0).entrySet()) {
                var actual=context.getValue(program.getLanguage().getRegister(field.getKey()),address(pc()),false);
                if (!BigInteger.valueOf(field.getValue()).equals(actual)) {
                    throw new IOException("Stopped(Unsupported)");
                }
            }
        }
        try {
            var decoded=new PseudoDisassembler(program).disassemble(address(pc()));
            if (decoded==null || !target.contains(decoded.getMaxAddress().getOffset())) {
                throw new UnknownInstructionException("Incomplete instruction at selection boundary");
            }
            byte[] code=decoded.getBytes();
            List<Integer> body=IntStream.range(0,code.length).map(i->Byte.toUnsignedInt(code[i])).boxed().toList();
            return new Input(pc(),body,current.cells);
        } catch (UsrException failure) {
            throw new IOException("Stopped(Unsupported)",failure);
        }
    }

    private static boolean memory(Cell cell) {
        return cell.name().startsWith("ram@");
    }

    private Address memoryAddress(Cell cell) {
        return address(Long.parseUnsignedLong(cell.name().substring(4),16));
    }

    private void put(PcodeThread<byte[]> thread,Cell cell) {
        var state=thread.getState();
        if (memory(cell)) {
            byte[] bytes=ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(cell.bits()).array();
            for (int i=0;i<cell.width()/8;i++) {
                if (((cell.known() >>> (i*8)) & 255)==255) {
                    state.setConcrete(memoryAddress(cell).add(i),new byte[]{bytes[i]});
                }
            }
        } else if (cell.known()!=0) {
            state.setRegisterValue(new RegisterValue(register(cell.name()),new BigInteger(Long.toUnsignedString(cell.bits()))));
        }
    }

    private long get(PcodeThread<byte[]> thread,Cell cell) {
        if (memory(cell)) {
            return thread.getState().inspectBigInteger(memoryAddress(cell),cell.width()/8).longValue();
        }
        return thread.getState().inspectRegisterValue(register(cell.name())).getUnsignedValue().longValue();
    }

    private PcodeThread<byte[]> prepare(Observer observer, Input input) {
        var thread=new PcodeEmulator(program.getLanguage(),observer).newThread();
        var address=address(input.pc());
        for (Cell cell : current.cells) {
            put(thread,cell);
        }
        byte[] data=new byte[input.code().size()];
        for (int i=0; i<data.length; i++) {
            data[i]=input.code().get(i).byteValue();
        }
        thread.getState().setConcrete(address,data);
        thread.overrideCounter(address);
        thread.overrideContextWithDefault();
        var context=program.getProgramContext();
        var value=context.getRegisterValue(context.getBaseContextRegister(),address);
        thread.overrideContext(java.util.Objects.requireNonNull(value,"Missing processor context"));
        return thread;
    }

    @Override public Step apply(Step step) throws IOException {
        prior=current;
        if (!read().equals(step.input())) {
            throw new IOException("Changed instruction or input");
        }
        Observer observer=new Observer();
        var thread=prepare(observer,step.input());
        Change delta=step.change();
        // Check every byte before the instruction runs. A store can start
        // outside the selection and still change its first instruction.
        for (Cell write : delta.writes()) {
            if (memory(write)) {
                long address=memoryAddress(write).getOffset();
                for (int i=0; i<write.width()/8; i++) {
                    if (target.contains(address+i)) {
                        throw new IOException("Guest wrote into code");
                    }
                }
            }
        }
        switch (delta.route()) {
            case "ghidra" -> {
                try {
                    thread.stepInstruction();
                } catch (RuntimeException error) {
                    throw observer.fault(error);
                }
                observer.verifyLength(step.input().code().size());
            }
            case "rust_port", "synthesized" -> {
                for (var read:step.syntheticReads()) {
                    var bytes=thread.getState().inspectConcrete(address(read.address()),read.size());
                    observer.appliedLoad(read.address(),bytes);
                }
                for (Cell write : delta.writes()) {
                    put(thread,write);
                    if (memory(write)) {
                        observer.appliedStore(write);
                    }
                }
                thread.overrideCounter(address(delta.nextPc()));
            }
            default -> throw new IOException("Stopped(Unsupported)");
        }

        var cells=new LinkedHashMap<String, Cell>();
        for (Cell cell : current.cells) {
            cells.put(cell.name(),cell);
        }
        var original=Map.copyOf(cells);
        List<Cell> observed=new ArrayList<>();
        List<String> writes=new ArrayList<>();
        List<String> stores=new ArrayList<>();
        for (Cell expected : delta.writes()) {
            Cell before=cells.get(expected.name());
            if (memory(expected)) {
                stores.add(expected.name());
            }
            long bits=get(thread,expected) & expected.known();
            var actual=new Cell(expected.name(),before==null ? 1 : before.version()+1,
                expected.width(),bits,expected.known(),expected.unknown());
            observed.add(actual);
            writes.add(actual.name());
            if (memory(actual)) {
                new MemoryWords(cells).write(actual);
            } else {
                cells.put(actual.name(),actual);
            }
        }
        if (!stores.equals(observer.stores)) {
            throw new IOException("Guest readback mismatch");
        }
        for (Cell preserved : current.cells) {
            if (!memory(preserved) && preserved.known()!=0 && !writes.contains(preserved.name()) &&
                    (get(thread,preserved) & preserved.known()) != preserved.bits()) {
                throw new IOException("Preserved register changed " + preserved.name());
            }
        }
        observer.verify(original,cells);
        var next=thread.getCounter().getOffset();
        var sources=new LinkedHashMap<>(current.sources);
        for (Cell write:observed) {
            sources.put(write.name(),delta.rule().startsWith("stub.")?"stub":
                delta.rule().startsWith("builtin.")?"builtin":"checkpoint");
        }
        current=new State(next,List.copyOf(cells.values()),Map.copyOf(sources));
        writes.add("PC");
        effects=observer.applied(writes);
        return new Step(step.sequence(),step.input(),new Change(next,delta.route(),delta.rule(),observed),
            step.syntheticReads());
    }
}
