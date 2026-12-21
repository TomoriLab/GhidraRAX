package ghidrarax.infrastructure.analysis;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidrarax.application.analysis.FunctionReport;
import ghidrarax.application.analysis.FunctionReport.Edge;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Read an existing function. No analysis command or program transaction is started here. */
public final class FunctionReader {
    private final int maxRows;
    private final java.util.function.Supplier<DecompInterface> decompilers;

    public FunctionReader() { this(4096,DecompInterface::new); }

    public FunctionReader(int maxRows,java.util.function.Supplier<DecompInterface> decompilers) {
        this.maxRows=maxRows;
        this.decompilers=decompilers;
    }

    private static void reference(Program program,Reference ref,Set<String> strings,
            Set<String> symbols,Set<String> references) {
        var address=ref.getToAddress();
        references.add(ref.getFromAddress()+" → "+address+"   "+ref.getReferenceType());
        var data=program.getListing().getDefinedDataAt(address);
        if (data!=null && data.hasStringValue()) {
            strings.add(address+"   "+data.getDataType().getName()+"   "+data.getValue());
        }
        var symbol=program.getSymbolTable().getPrimarySymbol(address);
        if (symbol!=null) {
            symbols.add((symbol.isExternal()?"import ":"symbol ")+symbol.getName(true));
        }
    }

    public FunctionReport inspect(Program program,Address cursor,TaskMonitor monitor) {
        long revision=program.getModificationNumber();
        String space=cursor.getAddressSpace().getName();
        var function=program.getFunctionManager().getFunctionContaining(cursor);
        if (function==null) {
            return new FunctionReport(revision,space,cursor.getOffset(),"","",List.of(),List.of(),
                List.of(),List.of(),List.of(),List.of(),"","No function at the selected address");
        }
        var entry=function.getEntryPoint();
        var instructions=new ArrayList<FunctionReport.Instruction>();
        var edges=new LinkedHashSet<Edge>();
        var strings=new LinkedHashSet<String>();
        var symbols=new LinkedHashSet<String>();
        var references=new LinkedHashSet<String>();
        var locals=new ArrayList<String>();
        var refs=program.getReferenceManager();
        String status="Complete";
        String decompiled="";
        try {
            monitor.checkCancelled();
            if (program.getSymbolTable().isExternalEntryPoint(entry)) {
                symbols.add("export "+function.getName());
            }
            for (Function caller:function.getCallingFunctions(monitor)) {
                references.add("Caller "+caller.getName()+" @ "+caller.getEntryPoint());
            }
            for (Function callee:function.getCalledFunctions(monitor)) {
                references.add("Callee "+callee.getName()+" @ "+callee.getEntryPoint());
            }
            for (var variable:function.getAllVariables()) {
                locals.add(variable.getName()+"   "+variable.getDataType().getDisplayName());
            }
            for (var instruction:program.getListing().getInstructions(function.getBody(),true)) {
                monitor.checkCancelled();
                if (instructions.size()==maxRows) {
                    status="Partial · instruction limit";
                    break;
                }
                long pc=instruction.getAddress().getOffset();
                instructions.add(new FunctionReport.Instruction(pc,instruction.toString(),
                    Arrays.stream(instruction.getPcode()).map(Object::toString).toList()));
                for (Address target:instruction.getFlows()) {
                    edges.add(new Edge(pc,target.getOffset(),instruction.getFlowType().getName()));
                }
                Address next=instruction.getFallThrough();
                if (next!=null) {
                    edges.add(new Edge(pc,next.getOffset(),"fallthrough"));
                }
                for (var ref:refs.getReferencesFrom(instruction.getAddress())) {
                    reference(program,ref,strings,symbols,references);
                }
                for (var ref:refs.getReferencesTo(instruction.getAddress())) {
                    references.add(instruction.getAddress()+" ← "+ref.getFromAddress()+"   "+ref.getReferenceType());
                }
            }
            var decompiler=decompilers.get();
            try {
                if (decompiler.openProgram(program)) {
                    var result=decompiler.decompileFunction(function,5,monitor);
                    if (result==null) {
                        status="Partial · no decompiler result";
                    } else if (result.decompileCompleted()) {
                        decompiled=result.getDecompiledFunction().getC();
                    } else {
                        status="Partial · "+result.getErrorMessage();
                    }
                } else {
                    status="Partial · "+decompiler.getLastMessage();
                }
            } catch (RuntimeException unavailable) {
                status="Partial · "+unavailable.getMessage();
            } finally {
                decompiler.dispose();
            }
        } catch (CancelledException stopped) {
            status="Partial · cancelled";
        }
        return new FunctionReport(revision,space,entry.getOffset(),function.getName(),
            function.getPrototypeString(true,true),instructions,List.copyOf(edges),
            List.copyOf(references),List.copyOf(symbols),List.copyOf(strings),locals,decompiled,status);
    }
}
