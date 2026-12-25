package ghidrarax.application.execution;

import static ghidrarax.application.execution.Model.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Convert explicitly supplied words to their canonical 64-bit storage. */
public final class Inputs {
    private static final Set<String> ARM=java.util.stream.IntStream.rangeClosed(0,30)
        .mapToObj(i->"X"+i).collect(java.util.stream.Collectors.toUnmodifiableSet());
    private static final Set<String> ARM_STACK=Set.of("SP");
    private static final Set<String> X86=Set.of("RAX","RCX","RDX","RBX","RSP","RBP","RSI","RDI",
        "R8","R9","R10","R11","R12","R13","R14","R15");
    private static final Set<String> NZCV=Set.of("N","Z","C","V");
    private static final Set<String> FLAGS=Set.of("CF","ZF","PF","OF","SF","AF");

    private Inputs() {}

    public static List<Cell> parse(String language,String text) {
        if (text.isBlank()) {
            return List.of();
        }
        boolean arm=language.equals("AARCH64:LE:64:v8A");
        Map<String,Cell> values=new LinkedHashMap<>();
        for (String entry : text.strip().toUpperCase(Locale.ROOT).split("[,\\s]+")) {
            if (!entry.matches("[A-Z][A-Z0-9]*=(0X[0-9A-F]+|[0-9]+)")) {
                throw new IllegalArgumentException("Expected register=value");
            }
            String[] parts=entry.split("=");
            String name=parts[0];
            long value=parts[1].startsWith("0X") ? Long.parseUnsignedLong(parts[1].substring(2),16)
                : Long.parseUnsignedLong(parts[1]);
            boolean flag=(arm ? NZCV : FLAGS).contains(name);
            if (name.matches(arm ? "W([0-9]|[12][0-9]|30)" : "E(AX|BX|CX|DX|DI|SI|SP|BP)")) {
                if ((value >>> 32)!=0) {
                    throw new IllegalArgumentException("Input exceeds 32 bits");
                }
                name=(arm ? "X" : "R") + name.substring(1);
            }
            if (!flag && !(arm ? (ARM.contains(name) || ARM_STACK.contains(name)) : X86.contains(name))) {
                throw new IllegalArgumentException("Unknown input register " + name);
            }
            if (values.put(name,Cell.constant(name,flag ? 1 : 64,value))!=null) {
                throw new IllegalArgumentException("Aliased input " + name);
            }
        }
        return List.copyOf(values.values());
    }
}
