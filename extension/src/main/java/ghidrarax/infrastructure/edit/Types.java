package ghidrarax.infrastructure.edit;

import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.QWordDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.data.WordDataType;
import java.util.HashSet;
import java.util.Map;
import java.util.regex.Pattern;

/** Keep proposed structures detached from the Program until its reviewed transaction begins. */
public final class Types {
    private static final CategoryPath CATEGORY=new CategoryPath("/GhidraRAX");
    private static final Map<String,DataType> SCALARS=Map.of("int",IntegerDataType.dataType,
        "void",VoidDataType.dataType,"char *",new PointerDataType(CharDataType.dataType,8),
        "u8",ByteDataType.dataType,"u16",WordDataType.dataType,"u32",DWordDataType.dataType,
        "u64",QWordDataType.dataType);
    private static final Pattern RECORD=Pattern.compile("struct ([A-Za-z_][A-Za-z0-9_]*)\\*\\{([^}]+)\\}");
    private static final Pattern MEMBER=Pattern.compile("(\\d+):(u8|u16|u32|u64):([A-Za-z_][A-Za-z0-9_]*)");

    public DataType parse(String type) {
        DataType scalar=SCALARS.get(type);
        if (scalar!=null) {
            return scalar;
        }
        var record=RECORD.matcher(type);
        if (!record.matches()) {
            throw new IllegalArgumentException("Unrecognized return type");
        }
        var structure=new StructureDataType(CATEGORY,record.group(1),0);
        var names=new HashSet<String>();
        int end=0;
        for (String field:record.group(2).split(",",-1)) {
            var member=MEMBER.matcher(field.strip());
            if (!member.matches()) {
                throw new IllegalArgumentException("Expected offset:width:name");
            }
            int offset=Integer.parseInt(member.group(1));
            var word=SCALARS.get(member.group(2));
            String name=member.group(3);
            if (offset<end || offset>4096-word.getLength() || !names.add(name)) {
                throw new IllegalArgumentException("Check field order, overlap, size and names");
            }
            end=offset+word.getLength();
            structure.growStructure(end-structure.getLength());
            structure.replaceAtOffset(offset,word,word.getLength(),name,null);
        }
        return new PointerDataType(structure,8);
    }

    public DataType resolve(String spec,DataTypeManager manager) {
        var type=parse(spec);
        if (type instanceof PointerDataType pointer && pointer.getDataType() instanceof Structure record
                && manager.getDataType(CATEGORY,record.getName())!=null) {
            throw new IllegalArgumentException("A structure with that name already exists");
        }
        return type;
    }
}
