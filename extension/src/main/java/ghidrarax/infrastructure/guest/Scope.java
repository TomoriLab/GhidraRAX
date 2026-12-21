package ghidrarax.infrastructure.guest;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidrarax.application.cpu.Abi;
import ghidrarax.application.cpu.CpuImage.Call;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Optional;

/** The worker accepts one half-open interval. Never include unrelated bytes to fill a gap. */
public record Scope(Address start,Address end,String title,Abi abi,List<Call> calls,boolean once) {
    private static Scope checked(AddressSetView body,String label,Abi abi,List<Call> calls,boolean once) {
        if (body.getNumAddressRanges()!=1) {
            throw new IllegalArgumentException("Choose a contiguous block or selection");
        }
        var end=body.getMaxAddress().next();
        if (end==null) {
            throw new IllegalArgumentException("Selection crosses the address space boundary");
        }
        return new Scope(body.getMinAddress(),end,label,abi,calls,once);
    }

    public Scope validate(Program program) {
        var listing=program.getListing();
        var leading=listing.getInstructionContaining(start);
        if (leading!=null && !leading.getMinAddress().equals(start)) {
            throw new IllegalArgumentException("Start at instruction boundary "+leading.getMinAddress());
        }
        var last=end.previous();
        var trailing=listing.getInstructionContaining(last);
        if (trailing!=null && !trailing.getMaxAddress().equals(last)) {
            throw new IllegalArgumentException("Extend to instruction boundary "+trailing.getMaxAddress());
        }
        if (program.getLanguageID().toString().startsWith("AARCH64") &&
                ((start.getOffset()|end.getOffset())&3)!=0) {
            throw new IllegalArgumentException("AArch64 needs a 4-byte instruction boundary at "+start+" and "+end);
        }
        return this;
    }

    public static Scope selection(AddressSetView body,boolean once) {
        return checked(body,"Selection",null,List.of(),once);
    }

    public static Scope block(Program program,Address cursor,TaskMonitor monitor) {
        try {
            monitor.checkCancelled();
            var body=new BasicBlockModel(program).getFirstCodeBlockContaining(cursor,monitor);
            if (body==null) {
                throw new IllegalArgumentException("No basic block at this address");
            }
            return checked(body,"Basic block",null,List.of(),false);
        } catch (CancelledException stopped) {
            throw new IllegalArgumentException("Block lookup cancelled",stopped);
        }
    }

    public static Scope function(Program program,Address cursor) {
        var function=program.getFunctionManager().getFunctionContaining(cursor);
        if (function==null) {
            throw new IllegalArgumentException("No function at this address");
        }
        var body=function.getBody();
        if (!function.getEntryPoint().equals(body.getMinAddress())) {
            throw new IllegalArgumentException("Select the entry block of a non-linear function");
        }
        var abi=new Convention().read(function);
        var calls=new LinkedHashMap<Long,Call>();
        var symbols=program.getSymbolTable();
        var refs=program.getReferenceManager();
        for (var instruction:program.getListing().getInstructions(body,true)) {
            for (var ref:refs.getReferencesFrom(instruction.getAddress())) {
                if (ref.getReferenceType().isCall()) {
                    var address=ref.getToAddress();
                    var name=Optional.ofNullable(symbols.getPrimarySymbol(address))
                        .map(symbol->symbol.getName()).orElse(address.toString());
                    calls.put(address.getOffset(),new Call(address.getOffset(),name,null));
                }
            }
        }
        return checked(body,function.getName()+" · "+abi.name(),abi,List.copyOf(calls.values()),false);
    }
}
