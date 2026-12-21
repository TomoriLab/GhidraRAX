package ghidrarax.infrastructure.edit;

import ghidra.framework.data.DomainObjectAdapterDB;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Program;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

/** Verified only for the ordinary single-Program transaction manager in the two tested 12.2 builds.
 * The field is read only to synchronize on the same monitor used by transaction admission and undo.
 * No lock is forcibly acquired and no module is opened. Unknown hosts retain the preview.
 */
public final class TransactionMonitor {
    private static final Set<String> HOSTS=Set.of(
        "df4971a33a4e3d67518c47ea5bf6fd5c4a923fa63dadf68309805b2cbc56051a",
        "90867232bed385794b5d4fda5f382aaac36d0dcac6d63815fa89be069abe2347");

    private static final List<String> CLASSES=List.of(
        "ghidra/framework/data/AbstractTransactionManager",
        "ghidra/framework/data/DomainObjectAdapter",
        "ghidra/framework/data/DomainObjectAdapterDB",
        "ghidra/framework/data/DomainObjectTransactionManager",
        "ghidra/program/database/ProgramDB");

    public Object resolve(Program program) {
        return resolve(program,DomainObjectAdapterDB.class,HOSTS);
    }

    Object resolve(Program program,Class<?> type,Set<String> accepted) {
        if (program.getClass()!=ProgramDB.class) {
            return null;
        }
        try {
            var hash=MessageDigest.getInstance("SHA-256");
            for (String name:CLASSES) {
                try (var stream=type.getResourceAsStream("/"+name+".class")) {
                    hash.update(stream.readAllBytes());
                }
            }
            if (!accepted.contains(HexFormat.of().formatHex(hash.digest()))) {
                return null;
            }
            var field=type.getDeclaredField("transactionMgr");
            field.setAccessible(true);
            var manager=field.get(program);
            return manager.getClass().getName().equals("ghidra.framework.data.DomainObjectTransactionManager")
                ?manager:null;
        } catch (ReflectiveOperationException | GeneralSecurityException | IOException | RuntimeException denied) {
            return null;
        }
    }
}
