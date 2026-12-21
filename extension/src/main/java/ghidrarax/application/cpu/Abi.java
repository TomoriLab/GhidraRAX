package ghidrarax.application.cpu;

import ghidrarax.application.execution.Model.Cell;
import ghidrarax.application.execution.Model.Target;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;

/** Verified integer scalar ABI. Custom prototypes always require named inputs. */
public record Abi(String name,List<String> parameters,String result,boolean arm) {
    private static final List<String> AMD64=List.of("RDI","RSI","RDX","RCX","R8","R9");
    private static final List<String> AAPCS=List.of("X0","X1","X2","X3","X4","X5","X6","X7");
    public static Abi identify(String language,String compiler,boolean standard,
            List<String> parameters,String result) {
        boolean arm="AARCH64:LE:64:v8A".equals(language);
        if (standard && compiler.equals(arm?"default":"gcc") && parameters.equals(arm?AAPCS:AMD64)
                && result.equals(arm?"X0":"RAX")) {
            return new Abi(arm?"AAPCS64":"System V AMD64",List.copyOf(parameters),result,arm);
        }
        return new Abi("Explicit inputs",List.of(),"",arm);
    }

    public CpuImage entry(Target target,List<Long> arguments,String source) {
        if (parameters.isEmpty() || arguments.size()>64) {
            throw new IllegalArgumentException("Specify input registers for an unconfirmed ABI or more than 64 arguments");
        }
        var cells=new ArrayList<Cell>();
        var sources=new LinkedHashMap<String,String>();
        long sp=arm ? 0x70000000L : 0x6ffffff8L;
        String stack=arm?"SP":"RSP";
        String link=arm?"X30":"ram@000000006ffffff8";
        cells.add(Cell.constant(stack,64,sp));
        cells.add(Cell.constant(link,64,target.end()));
        sources.put(stack,"abi");
        sources.put(link,"abi");
        // Reserve the low control words of the synthetic stack for deterministic guest services.
        for (Cell state:List.of(Cell.constant("ram@000000006ff00000",64,0x70010000L),
                Cell.constant("ram@000000006ff00008",64,1),
                Cell.constant("ram@000000006ff00020",16,'C'))) {
            cells.add(state);
            sources.put(state.name(),"builtin");
        }
        for (int i=0;i<arguments.size();i++) {
            String name=i<parameters.size()?parameters.get(i):String.format(Locale.ROOT,
                "ram@%016x",0x70000000L+8L*(i-parameters.size()));
            cells.add(Cell.constant(name,64,arguments.get(i)));
            sources.put(name,source);
        }
        var base=CpuImage.initial(target,List.of());
        return new CpuImage(target.start(),cells,base.regions(),List.of(),sources,true,true,base.limit());
    }
}
