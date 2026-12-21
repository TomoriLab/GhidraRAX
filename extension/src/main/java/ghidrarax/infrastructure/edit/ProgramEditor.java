package ghidrarax.infrastructure.edit;

import static ghidrarax.application.edit.Review.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidrarax.application.edit.Review;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.symbol.SourceType;
import ghidrarax.application.edit.ApplyReview;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/** The application owns review state. Only this adapter may write a Program. */
public final class ProgramEditor {
    private final Program program;
    private final Address cursor;
    private final Supplier<String> instance;
    private final Supplier<Source> source;
    private final Object monitor;

    public ProgramEditor(Program program,Address cursor,Supplier<String> instance,Supplier<Source> evidence) {
        this.program=program;
        this.cursor=cursor;
        this.instance=instance;
        source=evidence;
        monitor=new TransactionMonitor().resolve(program);
    }

    private String bytes() {
        try {
            var instruction=program.getListing().getInstructionAt(cursor);
            return HexFormat.of().formatHex(instruction.getBytes());
        } catch (ghidra.program.model.mem.MemoryAccessException | RuntimeException absent) {
            return "";
        }
    }

    public Baseline read() {
        long revision=program.getModificationNumber();
        var function=program.getFunctionManager().getFunctionContaining(cursor);
        if (function==null) {
            throw new IllegalArgumentException("Select a function first");
        }
        var raw=bytes();
        var proof=source==null?new Source(Kind.DIRECT,0,0,0,cursor.getOffset(),raw,
            "ghidra-listing-1",List.of(),true,true):source.get();
        if (proof.address()!=cursor.getOffset() || !proof.bytes().equals(raw)) {
            throw new IllegalArgumentException("Source instruction changed");
        }
        return new Baseline(instance.get(),revision,cursor.getAddressSpace().getName(),
            function.getEntryPoint().getOffset(),function.getName(),Objects.toString(function.getComment(),""),
            function.getReturnType().getDisplayName(),proof);
    }

    private boolean writeAndVerify(Field field,String value)
            throws ghidra.util.exception.InvalidInputException,ghidra.util.exception.DuplicateNameException {
        var function=program.getFunctionManager().getFunctionContaining(cursor);
        if (field==Field.NAME) {
            function.setName(value,SourceType.USER_DEFINED);
            return value.equals(function.getName());
        }
        if (field==Field.COMMENT) {
            function.setComment(value.isEmpty()?null:value);
            return value.equals(Objects.toString(function.getComment(),""));
        }
        var proposal=new Types().resolve(value,program.getDataTypeManager());
        function.setReturnType(proposal,SourceType.USER_DEFINED);
        return proposal.isEquivalent(function.getReturnType());
    }

    private void write(Field field,Entry edit) {
        try {
            if (!writeAndVerify(field,edit.after())) {
                throw new IllegalStateException("The Program changed the approved value");
            }
        } catch (ghidra.util.exception.InvalidInputException | ghidra.util.exception.DuplicateNameException invalid) {
            throw new IllegalArgumentException(invalid);
        }
    }

    public Status apply(Review plan,Runnable committed) {
        var gate=new TransactionMonitor();
        if (monitor==null) {
            return Status.PREVIEW_ONLY;
        }
        var programLock=((ProgramDB)program).getLock();
        var lock=programLock.writeLock();
        Status status;
        synchronized (monitor) {
            if (monitor!=gate.resolve(program)) {
                return Status.PREVIEW_ONLY;
            }
            if (program.isLocked() || program.getCurrentTransactionInfo()!=null ||
                    programLock.isWriteLockedByCurrentThread() || !lock.tryLock()) {
                return Status.BUSY;
            }
            try {
                var transaction=new ApplyReview(this::read,()->program.startTransaction("GhidraRAX · reviewed changes"),
                    this::write,(id,success)->{
                        // Ghidra flushes domain events synchronously when headless. Keep transaction
                        // admission serialized while releasing the data lock required by flush().
                        lock.unlock();
                        return program.endTransaction(id,success);
                    });
                status=transaction.perform(plan);
            } catch (RuntimeException uncertain) {
                plan.reject();
                status=Status.UNKNOWN;
            } finally {
                if (programLock.isWriteLockedByCurrentThread()) {
                    lock.unlock();
                }
            }
        }
        if (status==Status.APPLIED) {
            committed.run();
        }
        return status;
    }
}
