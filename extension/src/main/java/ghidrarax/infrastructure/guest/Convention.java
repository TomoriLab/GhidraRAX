package ghidrarax.infrastructure.guest;

import ghidra.program.model.data.DataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.listing.Function;
import ghidrarax.application.cpu.Abi;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/** Query the actual compiler's integer storage order before preparing any positional argument. */
public final class Convention {
    public Abi read(Function function) {
        var program=function.getProgram();
        var spec=program.getCompilerSpec();
        var convention=spec.getDefaultCallingConvention();
        var language=program.getLanguageID().toString();
        var compiler=spec.getCompilerSpecID().toString();
        if (function.hasVarArgs() || function.hasCustomVariableStorage() ||
                !convention.equals(function.getCallingConvention())) {
            return Abi.identify(language,compiler,false,List.of(),"");
        }
        DataType[] types=new DataType[language.startsWith("AARCH64")?9:7];
        Arrays.fill(types,UnsignedLongLongDataType.dataType);
        var registers=Arrays.stream(convention.getStorageLocations(program,types,false,false))
            .map(storage->storage.isRegisterStorage()?
                storage.getRegister().getName().toUpperCase(Locale.ROOT):"stack").toList();
        return Abi.identify(language,compiler,true,registers.subList(1,registers.size()),registers.getFirst());
    }
}
