package ghidrarax.infrastructure.guest;

import ghidra.pcode.emu.PcodeEmulationCallbacks;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.PcodeProgram;
import ghidra.pcode.exec.PcodeExecutorStatePiece;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Arrays;
import java.io.IOException;
import ghidrarax.application.execution.InstrumentedGuest.Effects;
import ghidrarax.application.cpu.Watches.Touch;
import ghidrarax.application.execution.Model.Cell;

/** Events come from the emulator, independently of the route selected by Rust. */
final class Observer implements PcodeEmulationCallbacks<byte[]> {
    int threads;
    int executions;
    int length;
    private int applications;
    private final List<Access> data=new ArrayList<>();
    private record Access(String name,int size,byte[] bytes,boolean store) {}
    boolean missing;
    final List<String> loads = new ArrayList<>();
    final List<String> stores = new ArrayList<>();

    @Override public void threadCreated(PcodeThread<byte[]> thread) { threads++; }

    @Override public void beforeExecuteInstruction(PcodeThread<byte[]> thread, Instruction instruction,
            PcodeProgram program) {
        executions++;
        length=instruction.getLength();
    }

    private static String location(byte[] offset) {
        return String.format(Locale.ROOT,"ram@%016x",ByteBuffer.wrap(offset)
            .order(ByteOrder.LITTLE_ENDIAN).getLong());
    }

    @Override public void afterLoad(PcodeThread<byte[]> thread, PcodeOp op, AddressSpace space,
            byte[] offset, int size, byte[] value) {
        loads.add(location(offset));
        data.add(new Access(location(offset),size,value.clone(),false));
    }

    @Override public void afterStore(PcodeThread<byte[]> thread, PcodeOp op, AddressSpace space,
            byte[] offset, int size, byte[] value) {
        stores.add(location(offset));
        data.add(new Access(location(offset),size,value.clone(),true));
    }

    void appliedLoad(long address,byte[] bytes) {
        var name=String.format(Locale.ROOT,"ram@%016x",address);
        loads.add(name);
        data.add(new Access(name,bytes.length,bytes.clone(),false));
    }

    void appliedStore(Cell cell) {
        var bytes=ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(cell.bits()).array();
        int size=cell.width()/8;
        stores.add(cell.name());
        data.add(new Access(cell.name(),size,Arrays.copyOf(bytes,size),true));
    }

    private void reject(Reason reason) {
        if (reason == Reason.EXECUTE_READ) {
            missing=true;
            throw new IllegalStateException("Uninitialized read");
        }
    }

    @Override public <A,U> int readUninitialized(PcodeThread<byte[]> thread,
            PcodeExecutorStatePiece<A,U> piece, AddressSpace space, A offset, int size, Reason reason) {
        reject(reason);
        return 0;
    }

    @Override public <A,U> AddressSetView readUninitialized(PcodeThread<byte[]> thread,
            PcodeExecutorStatePiece<A,U> piece, AddressSetView addresses, Reason reason) {
        reject(reason);
        return addresses;
    }

    IOException fault(RuntimeException error) {
        return new IOException(missing ? "Stopped(MissingInput)" : "P-code exception",error);
    }

    void verifyLength(int expected) throws IOException {
        if (length!=expected) {
            throw new IOException("Guest readback mismatch");
        }
    }

    void verify(Map<String, Cell> before, Map<String, Cell> after) throws IOException {
        for (Access event:data) {
            Cell cell=(event.store ? after : before).get(event.name);
            if (cell==null || event.size*8>cell.width()) {
                throw new IOException("Unregistered memory access");
            }
            byte[] bytes=ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(cell.bits()).array();
            if (!Arrays.equals(event.bytes,Arrays.copyOf(bytes,event.size))) {
                throw new IOException("Guest readback mismatch");
            }
        }
    }

    Effects applied(List<String> writes) {
        applications++;
        var touches=data.stream().map(item->new Touch(
            Long.parseUnsignedLong(item.name().substring(4),16),item.size(),item.store())).toList();
        return new Effects(threads==1,executions,applications,writes,loads,touches);
    }
}
