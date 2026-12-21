package ghidrarax.infrastructure.edit;

import static ghidrarax.application.edit.Review.*;
import static org.junit.jupiter.api.Assertions.*;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.framework.data.DomainObjectAdapterDB;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import ghidrarax.application.edit.Review;
import java.io.File;
import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public final class EditorTest {
    private ProgramDB program;
    private Address address;
    private ProgramEditor editor;
    private final AtomicInteger events=new AtomicInteger();

    @BeforeAll public static void init() throws Exception {
        if (!Application.isInitialized()) {
            var layout=new GhidraApplicationLayout(new File(System.getProperty("rax.ghidra")));
            Application.initializeApplication(layout,new HeadlessGhidraApplicationConfiguration());
        }
    }

    @BeforeEach public void create() throws Exception {
        var language=DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("AARCH64:LE:64:v8A"));
        program=new ProgramDB("synthetic",language,language.getDefaultCompilerSpec(),this);
        address=language.getDefaultSpace().getAddress(4096);
        int tx=program.startTransaction("fixture");
        try {
            program.getMemory().createInitializedBlock("text",address,64,(byte)0,TaskMonitor.DUMMY,false);
            program.getMemory().setBytes(address,java.util.HexFormat.of().parseHex("0000004ac0035fd6"));
            var body=new ghidra.program.model.address.AddressSet(address,address.add(7));
            assertTrue(new ghidra.app.cmd.disassemble.DisassembleCommand(address,body,true)
                .applyTo(program,TaskMonitor.DUMMY));
            program.getFunctionManager().createFunction("baseline",address,body,SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(tx,true);
        }
        program.clearUndo();
        editor=new ProgramEditor(program,address,()->"p",null);
    }
    @AfterEach public void close() {program.release(this);}

    private static Review approved(ProgramEditor edit,Map<Field,String> changes) {
        var before=edit.read();
        var review=new Review(before,changes);
        assertTrue(review.approve(before,changes,changes.keySet(),changes.keySet()));
        return review;
    }

    @Test public void fieldLayoutAndFunctionTypeUndoTogether() throws Exception {
        String layout="struct Entry*{0:u32:tag,8:u64:size}";
        var plan=approved(editor,Map.of(Field.RETURN_TYPE,layout,Field.COMMENT,"checked fields"));
        assertEquals(Status.APPLIED,editor.apply(plan,events::incrementAndGet),"type recovery");
        var manager=program.getDataTypeManager();
        var type=(ghidra.program.model.data.Structure)manager.getDataType("/GhidraRAX/Entry");
        assertNotNull(type);
        assertEquals("size",type.getComponentAt(8).getFieldName());
        assertEquals(16,type.getLength());
        assertEquals("Entry *",editor.read().type());
        program.undo();
        assertNull(manager.getDataType("/GhidraRAX/Entry"));
        assertEquals("",editor.read().comment());
        assertEquals(1,events.get());
    }

    @Test public void preservesConflictingTypesAndInvalidNames() throws Exception {
        for (var value:List.of("u8","u16","u32","u64","int","void","char *")) {
            assertNotNull(new Types().parse(value));
        }
        for (var value:List.of("struct Empty*{}","struct T*{5:u8}","struct T*{0:X:a}",
                "struct T*{0:u32:a,2:u16:b}","struct T*{0:u16:a,2:u32:a}",
                "struct T*{4094:u64:a}","struct T*{0:u32:6}")) {
            assertThrows(IllegalArgumentException.class,()->new Types().parse(value),value);
        }
        assertNotNull(new Types().resolve("char *",program.getDataTypeManager()));
        var emptyName=approved(editor,Map.of(Field.NAME,""));
        assertEquals(Status.ROLLED_BACK,editor.apply(emptyName,events::incrementAndGet),"cannot silently reset a name");
        var first=approved(editor,Map.of(Field.RETURN_TYPE,"struct Record*{0:u64:start}"));
        assertEquals(Status.APPLIED,editor.apply(first,events::incrementAndGet));
        var other=approved(editor,Map.of(Field.RETURN_TYPE,"struct Record*{0:u32:end}"));
        assertEquals(Status.ROLLED_BACK,editor.apply(other,events::incrementAndGet));
        var invalid=approved(editor,Map.of(Field.NAME,"bad name"));
        assertEquals(Status.ROLLED_BACK,editor.apply(invalid,events::incrementAndGet));
        assertEquals("baseline",editor.read().name());
        assertEquals(1,events.get());
        assertEquals(Status.APPLIED,editor.apply(approved(editor,Map.of(Field.COMMENT,"note")),events::incrementAndGet));
        assertEquals(Status.APPLIED,editor.apply(approved(editor,Map.of(Field.COMMENT,"")),events::incrementAndGet));
        assertEquals("",editor.read().comment());
    }

    @Test public void verifiesImplementationAndFallsBackToPreview() throws Exception {
        var gate=new TransactionMonitor();
        var fake=(Program)Proxy.newProxyInstance(Program.class.getClassLoader(),new Class<?>[]{Program.class},
            (instance,method,args)->{throw new AssertionError(method);});
        assertNull(gate.resolve(fake));
        assertNull(gate.resolve(program,DomainObjectAdapterDB.class,Set.of()));
        assertNull(gate.resolve(program,String.class,Set.of()));
        var other=new ProgramDB("other",program.getLanguage(),program.getLanguage().getDefaultCompilerSpec(),this);
        var review=approved(editor,Map.of(Field.COMMENT,"proposal"));
        try {
            program.addSynchronizedDomainObject(other);
            assertNull(gate.resolve(program));
            assertEquals(Status.PREVIEW_ONLY,editor.apply(review,events::incrementAndGet));
            var shared=new ProgramEditor(program,address,()->"p",null);
            assertEquals(Status.PREVIEW_ONLY,shared.apply(review,events::incrementAndGet));
            program.releaseSynchronizedDomainObject();
        } finally {
            other.release(this);
        }
        assertEquals(0,events.get());
    }

    @Test public void concurrentEditorCannotJoinBetweenReadbackAndCommit() throws Exception {
        var started=new CountDownLatch(1);
        var attempted=new CountDownLatch(1);
        var done=new CountDownLatch(1);
        var overlap=new AtomicBoolean(false);
        var entered=new AtomicBoolean(false);
        var competing=Thread.ofPlatform().start(()->{
            try {
                if (!started.await(2,TimeUnit.SECONDS)) {
                    return;
                }
                attempted.countDown();
                int transaction=program.startTransaction("external edit");
                try {
                    entered.set(true);
                    program.getFunctionManager().getFunctionAt(address).setComment("independent");
                } finally {
                    program.endTransaction(transaction,true);
                }
            } catch (InterruptedException failure) {
                Thread.currentThread().interrupt();
            } finally {
                done.countDown();
            }
        });
        var guarded=new ProgramEditor(program,address,()->{
            if (program.getCurrentTransactionInfo()!=null) {
                started.countDown();
                try {
                    assertTrue(attempted.await(2,TimeUnit.SECONDS));
                    long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(2);
                    while (competing.getState()!=Thread.State.BLOCKED && !entered.get() &&
                            System.nanoTime()<deadline) {
                        Thread.onSpinWait();
                    }
                    overlap.set(entered.get() || competing.getState()!=Thread.State.BLOCKED);
                } catch (InterruptedException failed) {
                    throw new AssertionError(failed);
                }
            }
            return "p";
        },null);
        var draft=approved(guarded,Map.of(Field.NAME,"approved"));
        assertEquals(Status.APPLIED,guarded.apply(draft,events::incrementAndGet));
        assertTrue(done.await(3,TimeUnit.SECONDS));
        assertFalse(overlap.get(),"isolated transaction");
        assertTrue(entered.get());
        assertEquals(1,events.get());
        assertEquals(2,program.getUndoStackDepth());
        assertEquals("independent",editor.read().comment());
        program.undo();
        assertEquals("approved",editor.read().name());
        assertEquals("",editor.read().comment());
        program.undo();
        assertEquals("baseline",editor.read().name());
    }

    @Test public void unavailableOrChangedObjectsCannotApply() throws Exception {
        var draft=approved(editor,Map.of(Field.NAME,"proposal"));
        assertTrue(program.lock("external lock"));
        try {
            assertEquals(Status.BUSY,editor.apply(draft,events::incrementAndGet));
        } finally {
            program.unlock();
        }
        var lock=program.getLock();
        try (var writer=lock.write()) {
            assertNotNull(writer);
            assertEquals(Status.BUSY,editor.apply(draft,events::incrementAndGet));
        }
        try (var reader=lock.read()) {
            assertNotNull(reader);
            assertEquals(Status.BUSY,editor.apply(draft,events::incrementAndGet));
        }
        var missing=new ProgramEditor(program,address.add(24),()->"p",null);
        assertThrows(IllegalArgumentException.class,missing::read);
        for (var proof:List.of(new Source(Kind.OBSERVED,1,1,1,4095,"0000004a","read",List.of(),true,true),
                new Source(Kind.OBSERVED,1,1,1,4096,"00000000","read",List.of(),true,true))) {
            var bad=new ProgramEditor(program,address,()->"p",()->proof);
            assertThrows(IllegalArgumentException.class,bad::read);
            assertEquals(Status.UNKNOWN,bad.apply(draft,events::incrementAndGet));
        }
        int tx=program.startTransaction("change original bytes");
        try {
            program.getListing().clearCodeUnits(address,address.add(3),false);
        } finally {
            program.endTransaction(tx,true);
        }
        assertEquals("",editor.read().source().bytes());
        assertEquals(Status.STALE,editor.apply(draft,events::incrementAndGet));
        assertEquals(0,events.get());
    }
}
