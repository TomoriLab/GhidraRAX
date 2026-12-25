package ghidrarax.infrastructure.guest;

import static ghidrarax.application.execution.Model.*;
import static org.junit.jupiter.api.Assertions.*;

import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import ghidrarax.application.execution.Session;
import ghidrarax.infrastructure.ipc.WorkerClient;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import ghidrarax.application.cpu.CpuImage;
import ghidrarax.application.edit.Review;
import ghidrarax.application.edit.Review.Field;
import ghidrarax.application.edit.Review.Status;
import ghidrarax.infrastructure.edit.ProgramEditor;
import java.util.Map;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

public final class InstructionTest {
    private static final String ARM = "AARCH64:LE:64:v8A";
    private static final String X86 = "x86:LE:64:default";
    private static final long PC = 0x401000;
    private static final Path BINARY = Path.of(System.getProperty("rax.root"),"target/debug/rax-worker");
    private static String metadata;

    @BeforeAll public static void init() throws Exception {
        var layout = new GhidraApplicationLayout(new File(System.getProperty("rax.ghidra")));
        if (!Application.isInitialized()) {
            Application.initializeApplication(layout,new HeadlessGhidraApplicationConfiguration());
        }
        Process process=new ProcessBuilder(BINARY.toString(),"--build-info").start();
        metadata=new String(process.getInputStream().readAllBytes(),StandardCharsets.UTF_8);
        assertEquals(0,process.waitFor());
    }

    private interface Exercise {
        void run(ProgramDB program,Target target,PcodeGuest guest,WorkerClient worker) throws Exception;
    }

    private void check(String arch, String code, List<Cell> seeds, Exercise test) throws Exception {
        var lang=DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(arch));
        var program=new ProgramDB("synthetic",lang,lang.getDefaultCompilerSpec(),this);
        try {
            byte[] bytes=HexFormat.of().parseHex(code);
            var base=lang.getDefaultSpace().getAddress(PC);
            int id=program.startTransaction("synthetic");
            try {
                program.getMemory().createInitializedBlock("test",base,128,(byte)0,TaskMonitor.DUMMY,false);
                program.getMemory().setBytes(base,bytes);
            } finally {
                program.endTransaction(id,true);
            }
            var target=new Target(1,"synthetic",program.getModificationNumber(),arch,
                base.getAddressSpace().getName(),PC,PC+bytes.length);
            var guest=new PcodeGuest(program,target,seeds);
            try (var worker=new WorkerClient(BINARY,metadata,ignored -> {},ignored -> {})) {
                worker.open(target);
                test.run(program,target,guest,worker);
            }
        } finally {
            program.release(this);
        }
    }

    @Test public void wideCpuStateStaysWithinFramesAndRecoversEveryStep() throws Exception {
        var words=java.util.stream.IntStream.range(0,340).mapToObj(i->
            Cell.constant("ram@%016x".formatted(0x70000000L+8L*i),64,i)).toList();
        check(X86,"ebfe",words,(program,target,guest,worker)->{
            var tail=new Session(target,worker,guest).execute("run",40,()->false);
            assertEquals(40,tail.confirmed(),"large trace committed");
            assertEquals(40,tail.steps().getLast().sequence());
            assertTrue(tail.steps().size()<40);
            var full=ghidrarax.infrastructure.records.Capture.history(worker,tail);
            for (int index=0;index<40;index++) {
                var row=full.steps().get(index);
                assertEquals(index+1,row.sequence());
                assertEquals(words.getLast(),row.input().reads().getLast());
            }
            assertEquals(40,full.notes().size());
        });
    }

    @Test public void realGuestAndBothEorPaths() throws Exception {
        check(ARM,"0000004a1f2003d50000014a",List.of(Cell.constant("X1",64,-1L)),
            (program,target,guest,worker)->{
                assertEquals(List.of(0,0,0,74),guest.read().code(),"decoded EOR bytes");
                var session=new Session(target,worker,guest);
                var step=session.execute("step",1,()->false);
                assertEquals(1,step.confirmed());
                assertEquals("rust_port",step.steps().getFirst().change().route());
                assertEquals(0,guest.effects().executions());
                assertEquals(1,guest.effects().applications());
                assertTrue(guest.effects().monitored());
                assertEquals(List.of("X0","PC"),guest.effects().writes());
                assertEquals(0,step.steps().getFirst().change().writes().getFirst().bits());
                var done=session.execute("run",10,()->false);
                assertEquals(3,done.confirmed());
                assertEquals("ghidra",done.steps().get(1).change().route());
                assertEquals(0xffff_ffffL,done.steps().getLast().change().writes().getFirst().bits());
                assertEquals(target.revision(),program.getModificationNumber());
                assertEquals(PC,session.execute("reset",1,()->false).pc());
            });
    }

    @Test public void independentUnknownDoesNotExecute() throws Exception {
        check(ARM,"0000014a",List.of(),(program,target,guest,worker)->{
            var session=new Session(target,worker,guest);
            var before=guest.read();
            IOException stop=assertThrows(IOException.class,()->session.execute("step",1,()->false));
            assertTrue(stop.getMessage().contains("MissingInput"));
            assertEquals(0,worker.status().confirmed());
            assertEquals(before,guest.read());
        });
    }

    @Test public void nativeX86LogicalAndBranch() throws Exception {
        check(X86,"31c0740490",List.of(),(program,target,guest,worker)->{
            var done=new Session(target,worker,guest).execute("run",8,()->false);
            assertEquals(2,done.confirmed());
            assertEquals(PC+8,done.pc());
            assertEquals("synthesized",done.steps().getFirst().change().route());
            var af=done.steps().getFirst().change().writes().stream()
                .filter(c->c.name().equals("AF")).findFirst().orElseThrow();
            assertEquals("arch_undefined",af.unknown().getFirst().reason());
            // Both steps are computed by the Rust port; no p-code execution runs.
            assertEquals(0,guest.effects().executions());
        });
    }

    @Test public void bothModesMatchEveryDeclaredCase() throws Exception {
        var rows=java.nio.file.Files.readAllLines(Path.of(System.getProperty("rax.root"),
            "docs/cpu-smoke-cases.csv"));
        assertEquals(19,rows.size());
        var tests=new java.util.ArrayList<org.junit.jupiter.api.function.Executable>();
        for (String line : rows.subList(1,rows.size())) {
            String[] part=line.split(",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)",-1);
            assertEquals(12,part.length);
            String name=part[0]+"/"+part[1];
            List<Cell> seeds=new java.util.ArrayList<>();
            for (String item : part[4].split("\\|")) {
                var entry=item.split("=");
                String register=entry[0].toUpperCase(java.util.Locale.ROOT);
                if (register.equals("EDI")) { register="RDI"; }
                if (register.equals("W0")) { register="X0"; }
                seeds.add(Cell.constant(register,64,Long.parseUnsignedLong(entry[1].substring(2),16)));
            }
            tests.add(()->{
                try {
                    check(part[0],part[3].substring(2),seeds,(program,target,guest,worker)->{
                        var execution=new Session(target,worker,guest);
                        List<Step> trace=null;
                        for (String mode : List.of("step","run")) {
                            if (mode.equals("run")) {
                                execution.execute("reset",1,()->false);
                            }
                            int count=Integer.parseInt(part[6]);
                            Snapshot snapshot;
                            if (count==0) {
                                var error=assertThrows(IOException.class,()->execution.execute(mode,32,()->false));
                                assertTrue(error.getMessage().contains("MissingInput"));
                                snapshot=worker.status();
                            } else {
                                snapshot=execution.execute(mode,32,()->false);
                                for (int i=1;mode.equals("step") && i<count;i++) {
                                    snapshot=execution.execute(mode,32,()->false);
                                }
                            }
                            assertEquals(count,snapshot.confirmed(),name);
                            assertEquals(Long.decode(part[8]).longValue(),snapshot.pc(),name);
                            if (trace!=null) {assertEquals(trace,snapshot.steps(),name);}
                            trace=snapshot.steps();
                            var values=new java.util.HashMap<String,Long>();
                            int stores=0;
                            int loads=0;
                            for (Step item : trace) {
                                assertNotEquals("fixture",item.change().route());
                                for (Cell write : item.change().writes()) {
                                    values.put(write.name(),write.bits());
                                    if (write.name().startsWith("ram@")) { stores++; }
                                }
                                if (List.of("mov.load","ldr.w").contains(item.change().rule())) {loads++;}
                            }
                            assertEquals(Integer.parseInt(part[10]),loads);
                            assertEquals(Integer.parseInt(part[11]),stores);
                            switch (part[1]) {
                                case "stack" -> {
                                    assertEquals(0x11223344L,values.get("ram@0000000070000004"));
                                    assertEquals(0x11223344L,values.get(part[0].equals(ARM)?"X1":"RCX"));
                                }
                                case "taken","fallthrough" -> {
                                    assertEquals(0x65L,values.get(part[0].equals(ARM)?"X0":"RAX"));
                                    assertEquals(part[1].equals("taken")?1L:0L,values.get(part[0].equals(ARM)?"Z":"ZF"));
                                }
                                case "clear" -> assertEquals(0L,values.get(part[0].equals(ARM)?"X0":"RAX"));
                                case "call" -> assertEquals(PC+(part[0].equals(ARM)?4:5),
                                    values.get(part[0].equals(ARM)?"X30":"ram@000000006ffffff8"));
                                default -> assertEquals(count,trace.size());
                            }
                        }
                        assertEquals(target.revision(),program.getModificationNumber());
                    });
                    System.out.println("PASS native "+name);
                } catch (Throwable error) {
                    throw new AssertionError(name+" "+error,error);
                }
            });
        }
        assertAll(tests);
    }


    @Test public void cancelAfterGuestWriteRestoresThePreInstructionState() throws Exception {
        for (String arch : List.of(X86,ARM)) {
            String call = arch.equals(X86) ? "e81b000000" : "08000094";
            List<Cell> seeds=List.of(Cell.constant("X30",64,0x1234));
            check(arch,call,arch.equals(X86)?List.of():seeds,(program,target,guest,worker)->{
                var before=guest.read();
                var done=new Session(target,worker,guest).execute("run",4,()->guest.pc()!=PC);
                assertEquals("Stopped(Cancelled)",done.state());
                assertEquals(0,done.confirmed());
                assertEquals(before,guest.read(),"uncommitted call was rolled back");
                assertEquals(1,guest.effects().executions());
            });
        }
    }

    @Test public void partialLoadsAndCallsDoNotLeakState() throws Exception {
        for (String arch : List.of(X86,ARM)) {
            String receiver=arch.equals(ARM)?"X0":"RAX";
            String load=arch.equals(ARM)?"e00340f9":"488b0424";
            for (boolean known : List.of(true,false)) {
                var source=known ? Cell.constant("ram@0000000070000000",64,0xaabbccdd11223344L) :
                    new Cell("ram@0000000070000000",0,64,0x11223344,0xffffffffL,
                            List.of(new Range(32,32,"missing_input")));
                check(arch,load,List.of(Cell.constant(receiver,64,0xdeadbeefdeadbeefL),source),
                        (program,target,guest,worker)->{
                    Session session=new Session(target,worker,guest);
                    Input before=guest.read();
                    if (known) {
                        var result=session.execute("step",1,()->false);
                        assertEquals(0xaabbccdd11223344L,result.steps().getFirst().change().writes().getFirst().bits());
                        assertEquals(List.of(source.name()),guest.effects().loads());
                    } else {
                        assertThrows(IOException.class,()->session.execute("step",1,()->false));
                        assertEquals(0,worker.status().confirmed());
                        assertEquals(before,guest.read());
                        assertEquals("Stopped(MissingInput)",worker.status().state());
                    }
                });
            }
        }
    }

    @Test public void stopAtFirstUnresolvedDependencyKeepsPriorCommit() throws Exception {
        check(X86,"31c09f",List.of(),(program,target,guest,worker)->{
            var session=new Session(target,worker,guest);
            assertThrows(IOException.class,()->session.execute("run",3,()->false));
            var stopped=worker.status();
            assertEquals(1,stopped.confirmed());
            assertEquals("Stopped(UndefinedDependency)",stopped.state());
            assertEquals(PC+2,stopped.pc());
            assertEquals(PC+2,guest.pc());
        });
    }

    @Test public void arithmeticAndNzcvAreComparedOnActualGhidra() throws Exception {
        int count=0;
        for (int width : List.of(32,64)) {
            long high=1L<<(width-1);
            long mask=width==64?-1L:0xffff_ffffL;
            for (boolean sub : List.of(false,true)) {
                String bytes=width==32?(sub?"0000016b":"0000012b"):(sub?"000001eb":"000001ab");
                java.util.Set<List<Long>> pairs=new java.util.LinkedHashSet<>();
                long[] edges={0,1,high-1,high,mask};
                for (long left : edges) {
                    for (long right : edges) {pairs.add(List.of(left,right));}
                }
                for (long left=0;left<16;left++) {
                    for (long right=0;right<16;right++) {pairs.add(List.of(left,right));}
                }
                assertEquals(277,pairs.size());
                check(ARM,bytes,List.of(),(program,base,ignored,worker)->{
                    long number=1;
                    for (List<Long> pair : pairs) {
                        for (int flags : List.of(0,1)) {
                            long left=pair.getFirst(), right=pair.getLast();
                            Target target=new Target(++number,base.program(),base.revision(),ARM,base.space(),PC,PC+4);
                            List<Cell> cells = new java.util.ArrayList<>();
                            cells.add(Cell.constant("X0",64,left|(~mask & 0xabcdef1200000000L)));
                            cells.add(Cell.constant("X1",64,right|(~mask & 0x1234567800000000L)));
                            for (String flag : List.of("N","Z","C","V")) { cells.add(Cell.constant(flag,1,flags)); }
                            var guest=new PcodeGuest(program,target,cells);
                            worker.open(target);
                            var result=new Session(target,worker,guest).execute("step",1,()->false);
                            long expected=(sub?left-right:left+right)&mask;
                            assertEquals(expected,result.steps().getFirst().change().writes().getFirst().bits());
                            assertEquals(1,guest.effects().executions());
                            assertEquals("ghidra",result.steps().getFirst().change().route());
                        }
                    }
                });
                count+=2*pairs.size();
            }
        }
        assertEquals(2216,count);
    }

    @Test public void eorFollowedByConcreteConsumer() throws Exception {
        for (String producer : List.of("0000004a","0000014a")) {
            check(ARM,producer+"02040091",List.of(),(program,base,ignored,worker)->{
                long n=1;
                for (long initial : new long[]{0,1,15,0x7fffffff,0x80000000L,0xffffffffL,0x65,0x64}) {
                    for (int nzcv=0;nzcv<16;nzcv++) {
                        Target target=new Target(++n,base.program(),base.revision(),ARM,base.space(),PC,PC+8);
                        long rhs = initial==0x65 ? 0x64 : initial==0x64 ? 0xffffffffL : 1;
                        List<Cell> seeds=new java.util.ArrayList<>();
                        seeds.add(Cell.constant("X0",64,0x1234567800000000L|initial));
                        seeds.add(Cell.constant("X1",64,0xabcdef1200000000L|rhs));
                        int shift=0;
                        for (String flag : List.of("V","C","Z","N")) {
                            seeds.add(Cell.constant(flag,1,(nzcv>>shift++)&1));
                        }
                        var guest=new PcodeGuest(program,target,seeds);
                        worker.open(target);
                        Session session=new Session(target,worker,guest);
                        var first=session.execute("step",1,()->false);
                        assertEquals(0,guest.effects().executions());
                        assertEquals(1,guest.effects().applications());
                        assertEquals(List.of("X0","PC"),guest.effects().writes());
                        long expected=producer.equals("0000004a")?0:initial^rhs;
                        assertEquals(expected,first.steps().getFirst().change().writes().getFirst().bits());
                        var last=session.execute("step",1,()->false);
                        assertEquals(1,guest.effects().executions());
                        assertEquals(expected+1,last.steps().getLast().change().writes().getFirst().bits());
                    }
                }
                assertEquals(1+8*16,n);
            });
        }
    }


    @Test public void repeatedAddressesAreCommittedInBoundedBatches() throws Exception {
        for (String architecture : List.of(X86,ARM)) {
            check(architecture,architecture.equals(ARM)?"00000014":"ebfe",List.of(),
                (program,target,guest,worker)->{
                    var session=new Session(target,worker,guest);
                    var view=session.execute("run",96,()->false);
                    assertEquals(96,view.confirmed());
                    assertEquals(4,view.version(),"three ordered batches");
                    assertEquals(PC,view.pc());
                    assertEquals(64,view.steps().size());
                    assertEquals(33,view.steps().getFirst().sequence());
                    assertEquals(96,view.steps().getLast().sequence());
                    assertTrue(view.steps().stream().allMatch(step->step.input().pc()==PC));
                    var flag=new java.util.concurrent.atomic.AtomicBoolean();
                    var started=new java.util.concurrent.CountDownLatch(1);
                    try (var runner=java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
                        var future=runner.submit(()->session.execute("run",500_000,()->{
                            started.countDown();
                            return flag.get();
                        }));
                        assertTrue(started.await(4,java.util.concurrent.TimeUnit.SECONDS));
                        Thread.sleep(20);
                        long before=System.nanoTime();
                        flag.set(true);
                        Snapshot result=future.get(1,java.util.concurrent.TimeUnit.SECONDS);
                        assertEquals("Stopped(Cancelled)",result.state());
                        assertEquals(PC,result.pc());
                        System.out.println("CANCEL "+architecture+" "+(System.nanoTime()-before)/1_000_000+" ms");
                    }
                });
        }
    }

    @Test public void addressContextCannotCarryAcrossInstructionBoundaries() throws Exception {
        check(X86,"90b810000000",List.of(),(program,original,ignored,worker)->{
            var second=program.getAddressFactory().getDefaultAddressSpace().getAddress(PC+1);
            int tx=program.startTransaction("change operand size");
            try {
                program.getProgramContext().setValue(program.getLanguage().getRegister("opsize"),
                    second,second,java.math.BigInteger.ZERO);
            } finally {
                program.endTransaction(tx,true);
            }
            assertThrows(IOException.class,ignored::read);
            var target=new Target(2,original.program(),program.getModificationNumber(),X86,
                original.space(),PC,PC+6);
            var guest=new PcodeGuest(program,target,List.of());
            worker.open(target);
            Session execution=new Session(target,worker,guest);
            execution.execute("step",1,()->false);
            assertEquals(PC+1,guest.pc());
            IOException invalid=assertThrows(IOException.class,guest::read);
            assertTrue(invalid.getMessage().contains("Unsupported"),"reject stale opsize");
        });
    }


    @Test public void overlappingStackWordsShareBytesAndRetainReasons() throws Exception {
        String slot="ram@0000000070000000";
        for (var arch:List.of(X86,ARM)) {
            var code=arch.equals(ARM)?"e00700b9e00340f9":"89442404488b0424";
            var input=List.of(Cell.constant(arch.equals(ARM)?"X0":"RAX",64,0x88776655L),
                new Cell(slot,0,64,0x44332211,0xffffffffL,List.of(new Range(32,32,"missing_input"))));
            check(arch,code,input,(program,target,guest,worker)->{
                var session=new Session(target,worker,guest);
                var trace=session.execute("step",1,()->false);
                assertEquals(1,trace.confirmed());
                var upper=guest.image().cells().stream().filter(c->c.name().equals(slot)).findFirst().orElseThrow();
                assertEquals(-1L,upper.known(),"store fills only the written bytes");
                assertEquals(0x8877665544332211L,upper.bits());
                var read=session.execute("step",1,()->false);
                assertEquals(0x8877665544332211L,read.steps().getLast().change().writes().getFirst().bits());
                assertEquals(List.of(slot),guest.effects().loads());
            });
            var load=arch.equals(ARM)?"e10740b9":"8b4c2404";
            check(arch,load,List.of(Cell.constant(slot,64,0x8877665544332211L)),(program,target,guest,worker)->{
                var result=new Session(target,worker,guest).execute("step",1,()->false);
                assertEquals(0x88776655L,result.steps().getFirst().change().writes().getFirst().bits());
            });
        }
    }

    @Test public void aStoreOverlappingTheFirstCodeByteIsRejected() throws Exception {
        check(X86,"89442404",List.of(Cell.constant("RAX",64,0x41424344L),
                Cell.constant("RSP",64,PC-6)),(program,target,guest,worker)->{
            Input before=guest.read();
            assertThrows(IOException.class,()->new Session(target,worker,guest).execute("step",1,()->false),
                "code overlap");
            assertEquals(before,guest.read());
            assertEquals(0,worker.status().confirmed());
        });
    }

    @Test public void declaredTransitionMustAgreeWithWhatGhidraDid() throws Exception {
        check(X86,"b810000000",List.of(Cell.constant("RAX",64,1)),
            (program,target,guest,worker)->{
                Input input=guest.read();
                var missing=new Change(PC+5,"ghidra","mov.eax",List.of());
                assertThrows(IOException.class,()->guest.apply(new Step(1,input,missing)));
                assertThrows(IOException.class,()->guest.apply(new Step(1,
                    new Input(0,input.code(),input.reads()),missing)));
                assertThrows(IOException.class,()->guest.apply(new Step(1,input,
                    new Change(PC+1,"unknown","other",List.of()))));
                guest.rollback();
                assertEquals(input,guest.read());
                var narrowed=new Target(2,"synthetic",program.getModificationNumber(),X86,
                    "ram",PC,PC+3);
                var clipped=new PcodeGuest(program,narrowed,List.of());
                assertThrows(IOException.class,clipped::read);
            });
        check(X86,"89442404",List.of(Cell.constant("RAX",64,1)),(program,target,guest,worker)->{
            var noMemory=new Change(PC+4,"ghidra","mov.store",List.of());
            assertThrows(IOException.class,()->guest.apply(new Step(1,guest.read(),noMemory)));
        });
    }

    @Test public void theCallbackItselfCanStopAnUninitializedAccess() throws Exception {
        var lower=new Cell("ram@0000000070000000",0,64,0x11223344,0xffff_ffffL,
            List.of(new Range(32,32,"missing_input")));
        check(X86,"488b0424",List.of(lower),(program,target,guest,worker)->{
            var load=new Step(1,guest.read(),new Change(PC+4,"ghidra","mov.rax.stack",List.of()));
            var error=assertThrows(IOException.class,()->guest.apply(load));
            assertTrue(error.getMessage().contains("MissingInput"));
            assertEquals(PC,guest.pc());
            var monitor = new Observer();
            assertThrows(IllegalStateException.class,()->monitor.readUninitialized(null,null,
                program.getAddressFactory().getDefaultAddressSpace(),0,4,
                ghidra.pcode.exec.PcodeExecutorStatePiece.Reason.EXECUTE_READ));
            assertEquals(0,monitor.readUninitialized(null,null,
                program.getAddressFactory().getDefaultAddressSpace(),0,4,
                ghidra.pcode.exec.PcodeExecutorStatePiece.Reason.INSPECT));
        });
    }

    @Test public void invalidOrMissingInstructionBytesDoNotAdvance() throws Exception {
        check(ARM,"ffffffff",List.of(),(program,target,guest,worker)->{
            assertThrows(IOException.class,guest::read);
            var elsewhere=new Target(2,target.program(),target.revision(),ARM,"ram",PC+1024,PC+2048);
            var absent=new PcodeGuest(program,elsewhere,List.of());
            assertThrows(IOException.class,absent::read);
            assertEquals(PC,guest.pc());
        });
    }

    @Test public void staleReadbackClearsPendingCredit() throws Exception {
        check(ARM,"0000004a",List.of(),(program,target,guest,worker)->{
            var forged=new ghidrarax.application.execution.InstrumentedGuest() {
                @Override public long pc() { return guest.pc(); }
                @Override public Input read() throws IOException { return guest.read(); }
                @Override public Step apply(Step step) throws IOException {
                    guest.apply(step);
                    return new Step(step.sequence(),step.input(),new Change(0,"rust_port","forged",List.of()));
                }
                @Override public void confirm() { throw new AssertionError("invalid readback committed"); }
                @Override public void rollback() { guest.rollback(); }
                @Override public void undoLast() {guest.undoLast();}
                @Override public void reset() {guest.reset();}
                @Override public Effects effects(){return guest.effects();}
            };
            var execution = new Session(target,worker,forged);
            assertThrows(IOException.class,()->execution.execute("step",1,()->false));
            assertEquals("Stopped(SemanticMismatch)",worker.status().state());
            assertEquals(PC,guest.pc());
        });
    }

    private static final String[] X86_FLAGS={"SF","ZF","CF","OF","PF","AF"};
    private static final int[] POSITIONS={7,6,0,11,2,4};
    private static int compareArithmetic(ProgramDB program,Target base,WorkerClient worker,
            String op,long a,long b,int flags,int runId) throws Exception {
        boolean wide=op.startsWith("48");
        int bits=wide?64:32;
        boolean cmp=op.startsWith("39") || op.startsWith("83f8");
        boolean add=op.endsWith("01c8") || op.equals("83c020");
        long left=wide?a:(0x1234567800000000L|(0xffff_ffffL&a));
        long right=wide?b:(0xabcdef1200000000L|(0xffff_ffffL&b));
        long rhs=op.startsWith("83")?Integer.parseInt(op.substring(4),16):b;
        long result=add ? a+rhs : a-rhs;
        if (!wide) { result &= 0xffff_ffffL; }
        long signedLeft=wide?a:(int)a, signedRight=wide?rhs:(int)rhs;
        long signedResult=wide?result:(int)result;
        java.math.BigInteger signedA=java.math.BigInteger.valueOf(signedLeft);
        java.math.BigInteger signedB=java.math.BigInteger.valueOf(signedRight);
        boolean overflow=!(add?signedA.add(signedB):signedA.subtract(signedB))
            .equals(java.math.BigInteger.valueOf(signedResult));
        boolean carry=add?Long.compareUnsigned(result,a)<0:Long.compareUnsigned(a,rhs)<0;
        boolean auxiliary=add?(a&15)+(rhs&15)>=16:(a&15)<(rhs&15);
        boolean[] expected={signedResult<0,result==0,carry,overflow,
            (Long.bitCount(result&255)&1)==0,auxiliary};
        var seeds=new java.util.ArrayList<Cell>();
        seeds.add(Cell.constant("RAX",64,left));
        seeds.add(Cell.constant("RCX",64,right));
        int ah=2;
        for (int i=0;i<6;i++) {
            seeds.add(Cell.constant(X86_FLAGS[i],1,(flags>>>i)&1));
            if (expected[i] && POSITIONS[i]<8) {ah|=1<<POSITIONS[i];}
        }
        var target=new Target(runId,base.program(),base.revision(),X86,base.space(),PC,base.end());
        var guest=new PcodeGuest(program,target,seeds);
        worker.open(target);
        Session session=new Session(target,worker,guest);
        var first=session.execute("step",1,()->false);
        var delta=first.steps().getFirst().change();
        String where=op+" "+bits+" "+Long.toUnsignedString(a,16)+" "+Long.toUnsignedString(rhs,16)+" "+flags;
        assertEquals("rust_port",delta.route(),where);
        assertEquals(PC+op.length()/2,first.pc(),where);
        assertEquals(0,guest.effects().executions(),where);
        assertEquals(1,guest.effects().applications(),where);
        assertEquals(cmp?6:7,delta.writes().size(),where);
        assertEquals(!cmp,guest.effects().writes().contains("RAX"),where);
        assertFalse(guest.effects().writes().contains("RCX"),where);
        if (!cmp) {assertEquals(result,delta.writes().getFirst().bits(),where);}
        for (int i=0;i<6;i++) {
            var cell=delta.writes().get(delta.writes().size()-6+i);
            assertEquals(X86_FLAGS[i],cell.name(),where);
            assertEquals(1L,cell.known(),where);
            assertEquals(expected[i]?1:0,cell.bits(),where);
        }
        var consumer=session.execute("step",1,()->false);
        assertEquals(1,guest.effects().executions(),where);
        assertEquals(1,guest.effects().applications(),where);
        var restored=consumer.steps().getLast().change().writes().getFirst();
        assertEquals(((cmp?left:result)&~0xff00L)|((long)ah<<8),restored.bits(),where);
        return runId+1;
    }

    @Test public void eightArithmeticFormsAndLahf() throws Exception {
        int[] counts={0,0,0};
        for (String op:List.of("01c8","29c8","4801c8","4829c8","39c8","83f865","83f864","83c020")) {
            check(X86,op+"9f",List.of(),(program,target,ignored,worker)->{
                boolean wide=op.startsWith("48");
                long high=wide?Long.MIN_VALUE:0x80000000L;
                long maximum=wide?-1L:0xffff_ffffL;
                long[][] pairs={{0,1},{1,1},{15,1},{high-1,1},{high,1},{maximum,1},{0x65,0x64},{0x64,maximum},{0xffff_ffe0L,1}};
                int number=2;
                for (int i=0;i<(op.equals("83c020")?9:8);i++) {
                    for (int seed=0;seed<64;seed++) {
                        number=compareArithmetic(program,target,worker,op,pairs[i][0],pairs[i][1],seed,number);
                        counts[0]++;
                    }
                }
                if (!wide) {
                    for (long seed:new long[]{0,0x65}) {
                        for (int af:new int[]{0,32}) {
                            number=compareArithmetic(program,target,worker,op,seed,1,af,number);
                            counts[1]++;
                        }
                    }
                }
                if (!op.startsWith("83") && !op.startsWith("39")) {
                    java.util.Set<List<Long>> cases=new java.util.LinkedHashSet<>();
                    long[] edges={0,1,high-1,high,maximum};
                    for (long a:edges) {
                        for (long b:edges) {cases.add(List.of(a,b));}
                    }
                    for (long a=0;a<16;a++) {
                        for (long b=0;b<16;b++) {cases.add(List.of(a,b));}
                    }
                    assertEquals(277,cases.size());
                    for (var pair:cases) {
                        for (int initial:new int[]{0,63}) {
                            number=compareArithmetic(program,target,worker,op,pair.getFirst(),pair.getLast(),initial,number);
                            counts[2]++;
                        }
                    }
                }
            });
        }
        assertArrayEquals(new int[]{4160,24,2216},counts);
        System.out.println("RAX_X86 initial-flag-cases=4160 fixed-consumers=24 arithmetic=2216");
    }
    @Test public void unregisteredFormStopsBeforeExecution() throws Exception {
        check(X86,"0f0b",List.of(),(program,target,guest,worker)->{
            var execution=new Session(target,worker,guest);
            assertThrows(IOException.class,()->execution.execute("step",1,()->false));
            assertEquals("Stopped(Unsupported)",worker.status().state());
            assertEquals(PC,guest.pc());
            assertEquals(0,worker.status().confirmed());
        });
    }

    @Test public void listingBoundariesAreCheckedBeforeTheFirstStep() throws Exception {
        for (String arch:List.of(X86,ARM)) {
            String code=arch.equals(X86)?"b81000000090":"0000004a1f2003d5";
            check(arch,code,List.of(),(program,target,guest,worker)->{
                var start=program.getLanguage().getDefaultSpace().getAddress(PC);
                var body=new ghidra.program.model.address.AddressSet(start,start.add(code.length()/2-1));
                var half=new ghidra.program.model.address.AddressSet(start.add(1),body.getMaxAddress());
                var shortEnd=new ghidra.program.model.address.AddressSet(start,start.add(1));
                if (ARM.equals(arch)) {
                    assertThrows(IllegalArgumentException.class,()->Scope.selection(half,false).validate(program));
                }
                int tx=program.startTransaction("decode for boundary check");
                try {
                    assertTrue(new ghidra.app.cmd.disassemble.DisassembleCommand(start,body,true)
                        .applyTo(program,TaskMonitor.DUMMY));
                } finally {
                    program.endTransaction(tx,true);
                }
                assertThrows(IllegalArgumentException.class,()->Scope.selection(half,false).validate(program));
                assertThrows(IllegalArgumentException.class,()->Scope.selection(shortEnd,false).validate(program));
                assertEquals(start,Scope.selection(body,false).validate(program).start());
                assertEquals(0,worker.status().confirmed());
            });
        }
    }

    @Test public void rejectsSparseOrReorderedEntryPointsAndCancelledDiscovery() throws Exception {
        check(X86,"90909090",List.of(),(program,target,guest,worker)->{
            var address=program.getAddressFactory().getDefaultAddressSpace().getAddress(PC);
            var body=new ghidra.program.model.address.AddressSet(address,address.add(3));
            body.add(address.add(8));
            assertThrows(IllegalArgumentException.class,()->Scope.selection(body,false));
            var monitor=new ghidra.util.task.TaskMonitorAdapter(true);
            monitor.cancel();
            assertThrows(IllegalArgumentException.class,()->Scope.block(program,address,monitor));
            int transaction=program.startTransaction("non-leading entry");
            try {
                program.getFunctionManager().createFunction("reordered",address.add(8),body,
                    ghidra.program.model.symbol.SourceType.USER_DEFINED);
            } finally {
                program.endTransaction(transaction,true);
            }
            assertThrows(IllegalArgumentException.class,()->Scope.function(program,address));
        });
    }

    @Test public void compilerStorageMustAgreeWithTheSelectedConvention() throws Exception {
        for (String id:List.of(X86,ARM)) {
            var language=DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(id));
            for (String compiler:List.of(id.equals(X86)?"gcc":"default","windows")) {
                var spec=language.getCompilerSpecByID(new ghidra.program.model.lang.CompilerSpecID(compiler));
                var program=new ProgramDB("ABI",language,spec,this);
                try {
                    var address=language.getDefaultSpace().getAddress(PC);
                    int transaction=program.startTransaction("create entry");
                    try {
                        program.getMemory().createInitializedBlock("text",address,64,(byte)0,TaskMonitor.DUMMY,false);
                        var entry=program.getFunctionManager().createFunction("entry",address,
                            new ghidra.program.model.address.AddressSet(address),
                            ghidra.program.model.symbol.SourceType.USER_DEFINED);
                        var model=new Convention();
                        entry.setCallingConvention(spec.getDefaultCallingConvention().getName());
                        assertEquals(compiler.equals("windows")?"Explicit inputs":id.equals(X86)?
                            "System V AMD64":"AAPCS64",model.read(entry).name(),"actual compiler locations");
                        entry.setVarArgs(true);
                        assertEquals("Explicit inputs",model.read(entry).name());
                        entry.setVarArgs(false);
                        entry.setCustomVariableStorage(true);
                        assertEquals("Explicit inputs",model.read(entry).name());
                        entry.setCustomVariableStorage(false);
                        if (compiler.equals("gcc")) {
                            entry.setCallingConvention("MSABI");
                            assertEquals("Explicit inputs",model.read(entry).name());
                        }
                    } finally {
                        program.endTransaction(transaction,true);
                    }
                } finally {
                    program.release(this);
                }
            }
        }
    }

    @Test public void restoresStackStateAndMaskOnANewRun() throws Exception {
        for (var arch:List.of(X86,ARM)) {
            var code=arch.equals(ARM)?"e00700b9e10740b91f2003d5":"894424048b4c240490";
            var source=arch.equals(ARM)?"X0":"RAX";
            var other=arch.equals(ARM)?"X2":"RBX";
            var partial=new Cell(other,3,64,1,1,
                List.of(new Range(1,1,"arch_undefined"),new Range(2,62,"missing_input")));
            var seeds=List.of(Cell.constant(source,64,0x434241L),partial);
            check(arch,code,seeds,(program,target,original,worker)->{
                var initial=CpuImage.initial(target,seeds);
                var guest=new PcodeGuest(program,target,initial);
                var host=new Session(target,worker,guest);
                worker.inputs(seeds);
                var ready=worker.prepare(initial);
                var baseline=guest.image();
                assertEquals("manual",baseline.sources().get(source),"seed provenance");
                host.execute("step",1,()->false);
                var snapshot=guest.image();
                assertEquals(PC+4,snapshot.pc());
                assertEquals(initial.regions(),snapshot.regions());
                assertTrue(snapshot.cells().contains(partial));
                assertTrue(snapshot.cells().stream().anyMatch(v->v.name().startsWith("ram@")));
                var expected=host.execute("step",1,()->false);
                var after=guest.image();
                var next=worker.prepare(snapshot);
                assertEquals(ready.run()+1,next.run());
                assertEquals(0,next.confirmed());
                assertEquals(PC+4,next.pc());
                var clone=new PcodeGuest(program,target,snapshot);
                assertEquals(snapshot,clone.image());
                var replay=new Session(target,worker,clone).execute("step",1,()->false);
                assertEquals(expected.steps().getLast().change(),replay.steps().getFirst().change());
                assertEquals(after,clone.image());
                assertEquals(PC,baseline.pc());
                assertEquals(PC+4,snapshot.pc());
            });
        }
    }

    private static Review approved(ProgramEditor editor,Map<Field,String> replacements) {
        var before=editor.read();
        var plan=new Review(before,replacements);
        assertTrue(plan.approve(before,replacements,plan.diff().keySet(),plan.diff().keySet()));
        return plan;
    }

    @Test public void anApprovedBundleCommitsOnceAndPreservesForeignTransactions() throws Exception {
        check(X86,"31c0c3",List.of(),(program,target,guest,worker)->{
            var address=program.getAddressFactory().getDefaultAddressSpace().getAddress(PC);
            var body=new ghidra.program.model.address.AddressSet(address,address.add(2));
            int tx=program.startTransaction("fixture");
            try {
                assertTrue(new ghidra.app.cmd.disassemble.DisassembleCommand(address,body,true)
                    .applyTo(program,TaskMonitor.DUMMY));
                program.getFunctionManager().createFunction("original",address,body,
                    ghidra.program.model.symbol.SourceType.USER_DEFINED);
            } finally {
                program.endTransaction(tx,true);
            }
            program.clearUndo();
            var editor=new ProgramEditor(program,address,()->"instance",null);
            var original=editor.read();
            var edits=Map.of(Field.NAME,"renamed",Field.COMMENT,"verified",Field.RETURN_TYPE,"int");
            var events=new java.util.concurrent.atomic.AtomicInteger();
            var plan=approved(editor,edits);
            assertEquals(Status.APPLIED,editor.apply(plan,events::incrementAndGet),"standalone commit");
            assertEquals(1,events.get());
            var after=editor.read();
            assertEquals("renamed",after.name());
            assertEquals("verified",after.comment());
            assertEquals("int",after.type());
            assertEquals(1,program.getUndoStackDepth());
            assertNotEquals(Status.APPLIED,editor.apply(plan,events::incrementAndGet));
            assertEquals(1,events.get());
            program.undo();
            var undone=editor.read();
            assertEquals(original.name(),undone.name());
            assertEquals(original.type(),undone.type());
            assertEquals(original.comment(),undone.comment());
            assertFalse(program.canUndo());
            var stale=approved(editor,edits);
            int outside=program.startTransaction("other author");
            try {
                program.getFunctionManager().getFunctionAt(address).setComment("external");
                assertEquals(Status.BUSY,editor.apply(stale,events::incrementAndGet));
                assertEquals("other author",program.getCurrentTransactionInfo().getDescription());
            } finally {
                assertTrue(program.endTransaction(outside,true));
            }
            assertEquals(Status.STALE,editor.apply(stale,events::incrementAndGet));
            assertEquals("external",editor.read().comment());
            var invalid=approved(editor,Map.of(Field.NAME,"temporary",Field.COMMENT,"temp",Field.RETURN_TYPE,"xyz???"));
            assertEquals(Status.ROLLED_BACK,editor.apply(invalid,events::incrementAndGet));
            assertEquals("external",editor.read().comment());
            assertEquals("original",editor.read().name());
            var rejected=approved(editor,edits);
            rejected.reject();
            assertEquals(Status.REJECTED,editor.apply(rejected,events::incrementAndGet));
            assertEquals(1,events.get());
            assertNull(program.getCurrentTransactionInfo());
        });
    }

    @Test public void replaysGuestAcrossExecutionBatchesAndTheConsoleTail() throws Exception {
        var build=new ghidrarax.application.records.Recording.Build("0.1.0-dev","id","rev","12.2",1,1,
            "rules","a".repeat(64));
        var capture=new ghidrarax.infrastructure.records.Capture(build);
        var source=Path.of(System.getProperty("rax.root"),"tests/fixtures/process/x86_64-hello.hex");
        var hello=HexFormat.of().parseHex(java.nio.file.Files.readString(source).replace("\n",""));
        int prefix=10_000;
        int payload=0x4000;
        int length=65537;
        var data=java.util.Arrays.copyOf(hello,payload+length);
        var bytes=java.nio.ByteBuffer.wrap(data).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        bytes.putLong(96,290+prefix).putLong(104,290+prefix);
        bytes.putLong(128,payload).putLong(136,0x410000).putLong(152,length).putLong(160,length);
        java.util.Arrays.fill(data,256,256+prefix,(byte)0x90);
        System.arraycopy(hello,256,data,256+prefix,34);
        bytes.putInt(256+prefix+6,0x410000).putInt(256+prefix+11,length);
        data[payload]=(byte)0xff;
        data[data.length-1]=(byte)0x80;
        var hash=java.security.MessageDigest.getInstance("SHA-256");
        hash.update(data,payload,length);
        var expected=HexFormat.of().formatHex(hash.digest());
        check(X86,"90",List.of(),(program,previous,guest,worker)->{
            int tx=program.startTransaction("Guest with binary output");
            try {
                program.getMemory().createFileBytes("large",0,data.length,
                    new java.io.ByteArrayInputStream(data),TaskMonitor.DUMMY);
            } finally {
                program.endTransaction(tx,true);
            }
            var target=new Target(2,previous.program(),program.getModificationNumber(),X86,
                previous.space(),0,-1L);
            var options=new ghidrarax.application.process.GuestOptions("0 /large","","","",7);
            worker.open(target);
            new ghidrarax.infrastructure.guest.GuestUpload().load(worker,program,options,options.tree(1));
            assertEquals(prefix,worker.advance(prefix).snapshot().confirmed());
            var stopped=worker.advance(12).snapshot();
            assertEquals("Exited(7)",stopped.state());
            var record=capture.recording("large",program,target,null,options,worker,stopped);
            assertTrue(record.findings().contains("stdout SHA-256   "+expected),"all binary bytes");
            var replayer=new ghidrarax.infrastructure.records.Replay(capture,
                ()->new WorkerClient(BINARY,metadata,unused->{},unused->{}));
            assertTrue(replayer.verify(program,target.program(),record),"more than 10,000 steps");
        });
    }

    @Test public void processArchiveIncludesBinaryOutputAndUncommittedFaults() throws Exception {
        var build=new ghidrarax.application.records.Recording.Build("0.1.0-dev","id","rev","12.2",1,1,
            "rules","a".repeat(64));
        var capture=new ghidrarax.infrastructure.records.Capture(build);
        var source=Path.of(System.getProperty("rax.root"),"tests/fixtures/process/aarch64-hello.hex");
        var binary=HexFormat.of().parseHex(java.nio.file.Files.readString(source).replace("\n",""));
        // The first syscall writes four bytes. The second requests an unsupported service.
        System.arraycopy(HexFormat.of().parseHex("e8ff8fd2010000d4"),0,binary,280,8);
        check(ARM,"1f2003d5",List.of(),(program,previous,guest,worker)->{
            int tx=program.startTransaction("Guest image");
            try {
                program.getMemory().createFileBytes("guest",0,binary.length,
                    new java.io.ByteArrayInputStream(binary),TaskMonitor.DUMMY);
            } finally {
                program.endTransaction(tx,true);
            }
            var target=new Target(2,previous.program(),program.getModificationNumber(),ARM,
                previous.space(),0,-1L);
            var options=new ghidrarax.application.process.GuestOptions("0 /app","","LANG=C","",7);
            worker.open(target);
            new ghidrarax.infrastructure.guest.GuestUpload().load(worker,program,options,options.tree(1));
            var stopped=worker.advance(16).snapshot();
            assertEquals("Stopped(Unsupported)",stopped.state());
            var record=capture.recording("guest",program,target,null,options,worker,stopped);
            assertTrue(record.findings().contains("stdout SHA-256   "+
                "0efd3adafcbf7fcc490c3b4bb9766058b72b5701cc35fab617402a0716e33b48"),"raw guest stdout");
            var replayer=new ghidrarax.infrastructure.records.Replay(capture,
                ()->new WorkerClient(BINARY,metadata,unused->{},unused->{}));
            assertTrue(replayer.verify(program,target.program(),record),"guest failure after last confirmed row");
        });
    }

    @Test public void replaysTheFailureAfterTheLastCommittedInstruction() throws Exception {
        var build=new ghidrarax.application.records.Recording.Build("0.1.0-dev","id","rev","12.2",1,1,
            "rules","a".repeat(64));
        var capture=new ghidrarax.infrastructure.records.Capture(build);
        check(X86,"31c09f",List.of(),(program,target,guest,worker)->{
            var initial=guest.image();
            worker.prepare(initial);
            var session=new Session(target,worker,guest);
            assertThrows(IOException.class,()->session.execute("run",3,()->false));
            var trace=worker.status();
            assertEquals(1,trace.confirmed());
            assertEquals("Stopped(UndefinedDependency)",trace.state());
            var record=capture.recording("partial",program,target,initial,null,worker,trace);
            var replayer=new ghidrarax.infrastructure.records.Replay(capture,
                ()->new WorkerClient(BINARY,metadata,unused->{},unused->{}));
            assertTrue(replayer.verify(program,target.program(),record),"replay must reproduce undefined dependency");
            assertEquals(trace,worker.status());
        });
    }

    @Test public void recordsTheCompleteTraceAndChecksLoadedBytesBeforeReplay() throws Exception {
        var build=new ghidrarax.application.records.Recording.Build("0.1.0-dev","id","rev","12.2",1,1,
            "rules","a".repeat(64));
        var capture=new ghidrarax.infrastructure.records.Capture(build);
        check(X86,"ebfe",List.of(Cell.constant("RAX",64,-1L)),(program,target,guest,worker)->{
            var initial=guest.image();
            var trace=new Session(target,worker,guest).execute("run",78,()->false);
            assertEquals(64,trace.steps().size());
            var chosen=new Location(target.session(),trace.run(),1,target.program(),target.revision(),target.space(),PC);
            var visible=worker.reviewWindow(trace,chosen);
            var guard=new ghidrarax.application.execution.RunGuard(target);
            assertTrue(guard.permits(true,visible,chosen),"outside current page");
            assertEquals(trace,worker.status());
            var record=capture.recording("loop",program,target,initial,null,worker,trace);
            assertNotNull(record,"record beyond window");
            var otherBuild=new ghidrarax.application.records.Recording.Build("0.1.0-dev","different","rev",
                "12.2",1,1,"rules","a".repeat(64));
            assertFalse(new ghidrarax.infrastructure.records.Capture(otherBuild)
                .canReplay(program,record,target.program()));
            var altered=new ghidrarax.application.records.Recording(record.id(),record.label(),record.created(),
                record.build(),record.binary(),record.target(),record.initial(),null,record.trace(),record.evidence(),
                java.util.Collections.nCopies(78,"other"),record.findings(),record.function());
            assertFalse(capture.canReplay(program,altered,target.program()));
            assertEquals(78,record.trace().confirmed());
            assertEquals(78,record.trace().steps().size());
            assertEquals(78,record.evidence().size());
            assertEquals(78,record.contexts().size());
            assertEquals("unavailable",record.binary().original());
            assertEquals(64,record.binary().definition().length());
            assertTrue(capture.canReplay(program,record,target.program()));
            var replayer=new ghidrarax.infrastructure.records.Replay(capture,
                ()->new WorkerClient(BINARY,metadata,unused->{},unused->{}));
            assertTrue(replayer.verify(program,target.program(),record),"fresh worker replay");
            assertEquals(trace,worker.status());
            var queries=new ghidrarax.infrastructure.analysis.Queries();
            assertThrows(IllegalArgumentException.class,()->queries.one(program,"1000 1001",TaskMonitor.DUMMY));
            assertThrows(IllegalArgumentException.class,()->queries.inspect(program,List.of(),TaskMonitor.DUMMY));
            assertThrows(IllegalArgumentException.class,()->queries.inspect(program,
                java.util.Collections.nCopies(129,1L),TaskMonitor.DUMMY));
            int edit=program.startTransaction("external byte");
            try {
                var at=program.getAddressFactory().getDefaultAddressSpace().getAddress(PC);
                program.getMemory().setByte(at,(byte)0x90);
                program.getMemory().createUninitializedBlock("bss",at.add(0x200),128,false);
                program.getRelocationTable().add(at,ghidra.program.model.reloc.Relocation.Status.APPLIED,1,
                    new long[]{PC},new byte[]{(byte)0xeb},"location");
            } finally {
                program.endTransaction(edit,true);
            }
            assertFalse(capture.canReplay(program,record,target.program()));
            assertFalse(replayer.verify(program,target.program(),record));
            assertThrows(IllegalArgumentException.class,()->capture.recording("stale",program,
                target,initial,null,worker,trace));
        });
    }

    @Test public void pathFailuresAreExplicitAndDoNotClaimInfeasibility() throws Exception {
        var runner=new ghidrarax.infrastructure.analysis.PathRunner(
            ()->new WorkerClient(BINARY,metadata,unused->{},unused->{}));
        check(X86,"31c07404",List.of(Cell.constant("RAX",64,9),Cell.constant("ram@0000000070000010",64,4)),
            (program,target,guest,worker)->{
                var image=guest.image();
                var trace=new Session(target,worker,guest).execute("run",5,()->false);
                var clean=runner.compare(program,target,image,worker,trace,"RAX",0,2,()->false);
                assertTrue(clean.contains("independent"),clean);
                var partial=runner.compare(program,target,image,worker,trace,"RAX",0,0,()->false);
                assertTrue(partial.contains("Partial · Limit"),partial);
                var intercepted=new CpuImage(image.pc(),image.cells(),image.regions(),
                    List.of(new CpuImage.Call(0x5000,"test",null)),image.sources(),true,true,image.limit());
                assertThrows(IllegalArgumentException.class,()->runner.compare(program,target,intercepted,
                    worker,trace,"RAX",0,1,()->false));
                var clipped=new Snapshot(1,90,1,"Paused",PC,trace.steps());
                assertThrows(IllegalArgumentException.class,()->runner.compare(program,target,image,
                    worker,clipped,"RAX",0,2,()->false));
                var fake=new Step(1,new Input(0,List.of(0),trace.steps().getFirst().input().reads()),
                    trace.steps().getFirst().change());
                var missing=new Snapshot(1,1,1,"Paused",0,List.of(fake));
                var error=assertThrows(IOException.class,()->runner.compare(program,target,image,
                    worker,missing,"RAX",0,2,()->false));
                assertTrue(error.getMessage().contains("lift"));
            });
        check(ARM,"40000034",List.of(Cell.constant("X0",64,0)),(program,target,guest,worker)->{
            var image=guest.image();
            var trace=new Session(target,worker,guest).execute("step",1,()->false);
            var unavailable=new ghidrarax.infrastructure.analysis.PathRunner(()->{
                throw new IOException("connection lost");
            });
            assertTrue(unavailable.compare(program,target,image,worker,trace,"X0",0,2,()->false)
                .contains("Unresolved · connection lost"));
            var polls=new java.util.concurrent.atomic.AtomicInteger();
            assertTrue(runner.compare(program,target,image,worker,trace,"X0",0,2,
                ()->polls.incrementAndGet()>1).contains("Replay differs"));
        });
    }

    @Test public void replaysTheAlternativeUsingRealPcodeOnBothGuests() throws Exception {
        var runner=new ghidrarax.infrastructure.analysis.PathRunner(
            ()->new WorkerClient(BINARY,metadata,unused->{},unused->{}));
        for (String arch:List.of(ARM,X86)) {
            String register=arch.equals(ARM)?"X0":"RDI";
            var seeds=List.of(Cell.constant(register,64,0));
            var bytes=arch.equals(ARM)?"40000034":"85ff7404";
            check(arch,bytes,seeds,(program,target,guest,worker)->{
                var image=guest.image();
                var session=new Session(target,worker,guest);
                var trace=session.execute("run",8,()->false);
                String result=runner.compare(program,target,image,worker,trace,register,0,2,()->false);
                assertTrue(result.contains("Verified"),"real p-code replay "+result);
                assertTrue(result.contains("= 0x1"),result);
                assertTrue(result.contains("0x401004"),result);
                assertEquals(trace,worker.status());
                var bounded=runner.compare(program,target,image,worker,trace,register,0,1,()->false);
                assertTrue(bounded.contains("Unresolved"),bounded);
                assertFalse(bounded.contains("unreachable"));
                assertTrue(runner.compare(program,target,image,worker,trace,register,0,2,()->true).contains("Cancelled"));
                assertThrows(IOException.class,()->runner.compare(program,target,image,worker,trace,
                    "OUTSIDE",0,2,()->false));
                int tx=program.startTransaction("external edit");
                try {
                    program.getMemory().setByte(program.getAddressFactory().getDefaultAddressSpace().getAddress(PC),(byte)0xff);
                } finally {
                    program.endTransaction(tx,true);
                }
                assertThrows(IllegalArgumentException.class,()->runner.compare(program,target,image,worker,
                    trace,register,0,2,()->false));
            });
        }
    }

    @Test public void automaticTrialsCannotMoveTheManualExecution() throws Exception {
        check(ARM,"400000341f2003d5c0035fd6",List.of(),(program,target,guest,worker)->{
            var address=program.getAddressFactory().getDefaultAddressSpace().getAddress(PC);
            var body=new ghidra.program.model.address.AddressSet(address,address.add(11));
            int tx=program.startTransaction("create branch fixture");
            try {
                assertTrue(new ghidra.app.cmd.disassemble.DisassembleCommand(address,body,true)
                    .applyTo(program,TaskMonitor.DUMMY));
                var function=program.getFunctionManager().createFunction("branch_trial",address,body,
                    ghidra.program.model.symbol.SourceType.USER_DEFINED);
                function.setCallingConvention(program.getCompilerSpec().getDefaultCallingConvention().getName());
            } finally {
                program.endTransaction(tx,true);
            }
            var before=worker.status();
            var trials=new ghidrarax.infrastructure.analysis.TrialRunner(
                ()->new WorkerClient(BINARY,metadata,unused->{},unused->{}));
            for (long input:List.of(0L,1L)) {
                var result=trials.run("test",program,address,input,TaskMonitor.DUMMY);
                assertTrue(result.complete(),result.text());
                assertTrue(result.text().contains(input==0?"2 steps":"3 steps"),result.text());
                assertTrue(result.text().contains("X0 (inferred)"),result.text());
                assertTrue(result.text().contains("X0 = "+(input==0)),result.text());
            }
            var cancelled=new ghidra.util.task.TaskMonitorAdapter(true);
            cancelled.cancel();
            assertFalse(trials.run("test",program,address,1,cancelled).complete());
            assertFalse(trials.run("test",program,address.add(32),0,TaskMonitor.DUMMY).complete());
            assertEquals(before,worker.status());
        });
    }

    @Test public void builtinLimitPausesBeforeTheCall() throws Exception {
        check(ARM,"080000941f2003d5",List.of(),(program,target,original,worker)->{
            var values=new java.util.ArrayList<Cell>();
            values.add(Cell.constant("X0",64,0x70000000L));
            for (int i=0;i<32;i++) {
                var name=String.format(java.util.Locale.ROOT,"ram@%016x",0x70000000L+8L*i);
                values.add(Cell.constant(name,64,-1));
            }
            var base=CpuImage.initial(target,values);
            var frame=new CpuImage(PC,base.cells(),base.regions(),
                List.of(new CpuImage.Call(PC+32,"strlen",null)),base.sources(),true,true,base.limit());
            worker.prepare(frame);
            var guest=new PcodeGuest(program,target,frame);
            var before=guest.image();
            assertThrows(IOException.class,()->new Session(target,worker,guest).execute("run",1,()->false));
            assertEquals("Paused",worker.status().state(),"limit is resumable");
            assertEquals(before,guest.image());
            assertEquals(0,worker.status().confirmed());
        });
    }

    @Test public void guestRuntimeObservesOnlyBytesReadThroughTheTerminator() throws Exception {
        for (String arch:List.of(X86,ARM)) {
            String code=arch.equals(ARM)?"080000941f2003d5":"e81b00000090";
            check(arch,code,List.of(),(program,target,original,worker)->{
                var base=CpuImage.initial(target,List.of(
                    Cell.constant(arch.equals(X86)?"RDI":"X0",64,0x70000010L),
                    Cell.constant("ram@0000000070000010",64,0x9988004544434241L)));
                var image=new CpuImage(PC,base.cells(),base.regions(),
                    List.of(new CpuImage.Call(PC+32,"strlen",null)),base.sources(),true,true,base.limit());
                worker.prepare(image);
                var guest=new PcodeGuest(program,target,image);
                var control=new Session(target,worker,guest);
                var result=control.execute("step",1,()->false);
                assertEquals(1,result.confirmed());
                assertEquals(5,result.steps().getFirst().change().writes().getLast().bits());
                assertEquals(List.of("ram@0000000070000010"),guest.effects().loads(),"read plan");
                assertEquals(6,guest.effects().touches().getFirst().size());
                assertTrue(result.notes().getFirst().assumptions().contains("strlen (builtin)"));
            });
        }
    }

    @Test public void rejectsUnsupportedOrPartialStubsBeforeGuestMutation() throws Exception {
        for (var arch:List.of(X86,ARM)) {
            var code=arch.equals(ARM)?"080000941f2003d5":"e81b00000090";
            check(arch,code,List.of(),(program,target,original,worker)->{
                var base=CpuImage.initial(target,List.of());
                for (int i=0;i<3;i++) {
                    var first=new CpuImage.Patch(0x70000008,4,0x44434241);
                    var bad=new CpuImage.Patch(0x9000,1,1);
                    var stub=i==0?null:new CpuImage.Stub(9,i==1?List.of(first,bad):
                        List.of(first,new CpuImage.Patch(0x7000000c,1,0)));
                    var image=new CpuImage(PC,base.cells(),base.regions(),
                        List.of(new CpuImage.Call(PC+32,"replacement",stub)),base.sources(),true,true,base.limit());
                    worker.prepare(image);
                    var guest=new PcodeGuest(program,target,image);
                    var host=new Session(target,worker,guest);
                    var entry=guest.image();
                    if (i<2) {
                        assertThrows(IOException.class,()->host.execute("step",1,()->false),"stop external");
                        assertEquals(0,worker.status().confirmed());
                        assertEquals(entry,guest.image());
                        assertEquals(PC,guest.pc());
                    } else {
                        var after=host.execute("step",1,()->false);
                        assertEquals(1,after.confirmed());
                        assertEquals("stub.replacement",after.steps().getFirst().change().rule());
                        assertTrue(after.notes().getFirst().assumptions().contains("replacement (stub)"));
                        assertEquals(arch.equals(X86)?PC+5:PC+4,after.pc());
                        assertTrue(guest.image().cells().contains(new Cell("ram@0000000070000008",
                            1,32,0x44434241,0xffffffffL,List.of())));
                        assertEquals(0,guest.effects().executions());
                        assertTrue(worker.memory().contains("ABCD"),"visible string");
                        assertTrue(worker.memory().contains("replacement (stub)"));
                    }
                }
            });
        }
    }

    @Test public void watchesStopAtDurableBoundariesOnBothGuests() throws Exception {
        for (var arch:List.of(ARM,X86)) {
            var code=arch.equals(ARM)?"e00700b9e10740b91f2003d5":"894424048b4c240490";
            var seeds=List.of(Cell.constant(arch.equals(ARM)?"X0":"RAX",64,0x11223344));
            check(arch,code,seeds,(program,target,guest,worker)->{
                var watch=new ghidrarax.application.cpu.Watches(List.of(
                    new ghidrarax.application.cpu.Watches.Rule(target.space(),PC,1,
                        ghidrarax.application.cpu.Watches.Action.EXECUTE,true),
                    new ghidrarax.application.cpu.Watches.Rule(target.space(),0x70000007,1,
                        ghidrarax.application.cpu.Watches.Action.WRITE,true),
                    new ghidrarax.application.cpu.Watches.Rule(target.space(),0x70000004,4,
                        ghidrarax.application.cpu.Watches.Action.READ,true)));
                var host=new Session(target,worker,guest);
                for (int i=0;i<=3;i++) {
                    var snapshot=host.execute("run",8,()->false,watch);
                    assertEquals(i,snapshot.confirmed(),"watch boundary");
                    assertEquals(Math.min(i+1,3),watch.hits().size());
                    assertEquals(i==3?"Stopped(Complete)":"Paused",snapshot.state());
                    assertEquals(i==3?target.end():PC+i*4,guest.pc());
                }
                assertEquals(PC,watch.hits().getFirst().pc());
                assertEquals(1,watch.hits().get(1).sequence());
                assertEquals(4,watch.hits().get(2).size());
                var watched=worker.status().steps();
                host.execute("reset",1,()->false,watch);
                assertTrue(watch.hits().isEmpty());
                var ordinary=host.execute("run",8,()->false);
                assertEquals(watched,ordinary.steps());
            });
        }
    }

    @Test public void failedDecompilationStillAllowsReview() throws Exception {
        check(X86,"31c090c3",List.of(),(program,target,guest,worker)->{
            var start=program.getAddressFactory().getDefaultAddressSpace().getAddress(PC);
            var body=new ghidra.program.model.address.AddressSet(start,start.add(3));
            int tx=program.startTransaction("add call and type information");
            try {
                assertTrue(new ghidra.app.cmd.disassemble.DisassembleCommand(start,body,true)
                    .applyTo(program,TaskMonitor.DUMMY));
                var source=ghidra.program.model.symbol.SourceType.USER_DEFINED;
                var functions=program.getFunctionManager();
                var function=functions.createFunction("root",start,body,source);
                function.addLocalVariable(new ghidra.program.model.listing.LocalVariableImpl("counter",
                    ghidra.program.model.data.IntegerDataType.dataType,-16,program),source);
                var caller=start.add(32);
                var callee=start.add(48);
                for (var address:List.of(caller,callee)) {
                    functions.createFunction(address.equals(caller)?"outer":"inner",address,
                        new ghidra.program.model.address.AddressSet(address),source);
                }
                var refs=program.getReferenceManager();
                var call=ghidra.program.model.symbol.RefType.UNCONDITIONAL_CALL;
                refs.addMemoryReference(caller,start,call,source,0);
                refs.addMemoryReference(start,callee,call,source,1);
                program.getListing().createData(start.add(64),ghidra.program.model.data.IntegerDataType.dataType);
                refs.addMemoryReference(start.add(2),start.add(64),ghidra.program.model.symbol.RefType.DATA,source,1);
                refs.addRegisterReference(start.add(2),0,program.getRegister("RAX"),
                    ghidra.program.model.symbol.RefType.READ,source);
                refs.addExternalReference(start.add(3),"demo","imported",null,source,0,call);
            } finally {
                program.endTransaction(tx,true);
            }
            var version=program.getModificationNumber();
            var scope=Scope.function(program,start);
            assertTrue(scope.calls().stream().anyMatch(c->c.name().equals("inner")));
            var shortReport=new ghidrarax.infrastructure.analysis.FunctionReader(1,
                ghidra.app.decompiler.DecompInterface::new).inspect(program,start,TaskMonitor.DUMMY);
            assertEquals(1,shortReport.listing().size());
            assertTrue(shortReport.status().contains("limit"));
            for (var failure:List.of("open","timeout","exception","missing")) {
                var reader=new ghidrarax.infrastructure.analysis.FunctionReader(99,
                    ()->new ghidra.app.decompiler.DecompInterface() {
                        @Override public boolean openProgram(ghidra.program.model.listing.Program input) {
                            return !failure.equals("open");
                        }

                        @Override public String getLastMessage() { return "Unavailable"; }

                        @Override public ghidra.app.decompiler.DecompileResults decompileFunction(
                                ghidra.program.model.listing.Function function,int seconds,TaskMonitor monitor) {
                            if (failure.equals("exception")) {
                                throw new IllegalStateException("Decompiler process terminated");
                            }
                            if (failure.equals("missing")) {
                                return null;
                            }
                            return new ghidra.app.decompiler.DecompileResults(function,function.getProgram().getLanguage(),
                                function.getProgram().getCompilerSpec(),null,"Timeout",null,
                                ghidra.app.decompiler.DecompileProcess.DisposeState.DISPOSED_ON_TIMEOUT);
                        }
                    });
                var report=reader.inspect(program,start,TaskMonitor.DUMMY);
                assertTrue(report.status().startsWith("Partial"),failure);
                assertTrue(report.decompiled().isEmpty());
                assertEquals(3,report.listing().size());
                assertTrue(report.references().stream().anyMatch(s->s.contains("Caller outer")),
                    report.references().toString());
                assertTrue(report.references().stream().anyMatch(s->s.contains("Callee inner")),
                    report.references().toString());
                assertTrue(report.symbols().stream().anyMatch(s->s.contains("import ")),report.symbols().toString());
                assertTrue(report.locals().getFirst().contains("counter"));
                assertEquals(version,program.getModificationNumber());
            }
        });
    }

    @Test public void readsProgramFunctionsAndReferencesWithoutEdits() throws Exception {
        for (String arch : List.of(ARM,X86)) {
            String code=arch.equals(ARM) ? "0000004a1f2003d5c0035fd6" : "31c0740190c3";
            check(arch,code,List.of(),(program,target,guest,worker)->{
                var start=program.getAddressFactory().getDefaultAddressSpace().getAddress(PC);
                var body=new ghidra.program.model.address.AddressSet(start,start.add(code.length()/2-1));
                var data=start.add(64);
                int tx=program.startTransaction("label test function");
                try {
                    assertTrue(new ghidra.app.cmd.disassemble.DisassembleCommand(start,body,true)
                        .applyTo(program,TaskMonitor.DUMMY));
                    var source=ghidra.program.model.symbol.SourceType.USER_DEFINED;
                    var function=program.getFunctionManager().createFunction("sample",start,body,source);
                    assertNotNull(function);
                    program.getMemory().setBytes(data,"Mosaic\0".getBytes(StandardCharsets.US_ASCII));
                    program.getListing().createData(data,ghidra.program.model.data.StringDataType.dataType,7);
                    var refs=program.getReferenceManager();
                    refs.addMemoryReference(start,data,ghidra.program.model.symbol.RefType.DATA,source,0);
                    refs.addMemoryReference(start.add(48),start,ghidra.program.model.symbol.RefType.UNCONDITIONAL_CALL,source,0);
                    program.getSymbolTable().addExternalEntryPoint(start);
                } finally {
                    program.endTransaction(tx,true);
                }
                long version=program.getModificationNumber();
                var reader=new ghidrarax.infrastructure.analysis.FunctionReader();
                var report=reader.inspect(program,start,TaskMonitor.DUMMY);
                assertEquals("sample",report.name(),"real function");
                assertEquals(PC,report.entry());
                assertFalse(report.edges().isEmpty());
                assertFalse(report.listing().getFirst().pcode().isEmpty());
                assertTrue(report.references().stream().anyMatch(s->s.contains("→")));
                assertTrue(report.references().stream().anyMatch(s->s.contains("←")));
                assertTrue(report.strings().stream().anyMatch(s->s.contains("Mosaic")));
                assertTrue(report.symbols().stream().anyMatch(s->s.contains("export")));
                assertTrue(report.decompiled().contains("sample"),report.status());
                var fallback=reader.inspect(program,start.add(32),TaskMonitor.DUMMY);
                assertTrue(fallback.status().contains("No function"));
                var cancelled=new ghidra.util.task.TaskMonitorAdapter(true);
                cancelled.cancel();
                var incomplete=reader.inspect(program,start,cancelled);
                assertTrue(incomplete.status().contains("Partial"));
                assertEquals(version,program.getModificationNumber());
            });
        }
    }

}
