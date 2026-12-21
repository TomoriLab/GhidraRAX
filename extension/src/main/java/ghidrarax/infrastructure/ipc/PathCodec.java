package ghidrarax.infrastructure.ipc;

import static ghidrarax.infrastructure.ipc.Messages.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.UsrException;
import ghidrarax.application.analysis.Paths;
import ghidrarax.application.execution.Model.Snapshot;
import ghidrarax.application.execution.Model.Target;
import ghidrarax.infrastructure.guest.PcodeGuest;
import java.io.IOException;
import java.util.ArrayList;

/** Transfer raw p-code coordinates. The worker binds them to the confirmed sequence and bytes. */
final class PathCodec {
    private PathCodec() {}

    private static JsonObject node(Varnode varnode) {
        var slot=new JsonObject();
        String bank=varnode.isConstant()?"constant":varnode.isUnique()?"unique":
            varnode.isRegister()?"register":"ram";
        slot.addProperty("bank",bank);
        slot.addProperty("size",varnode.getSize());
        slot.addProperty("offset",hex(varnode.getOffset()));
        return slot;
    }

    static JsonObject request(Program program,Target target,Snapshot trace,String name,long first,int count)
            throws IOException {
        var data=new JsonObject();
        data.addProperty("session",target.session());
        data.addProperty("run",trace.run());
        data.addProperty("register",name);
        data.addProperty("first",hex(first));
        data.addProperty("count",count);
        var addresses=new JsonObject();
        for (var cell:trace.steps().getFirst().input().reads()) {
            if (!cell.name().startsWith("ram@")) {
                var register=PcodeGuest.resolve(program,target.language().startsWith("AARCH64"),cell.name());
                addresses.addProperty(cell.name(),hex(register.getAddress().getOffset()));
            }
        }
        data.add("addresses",addresses);
        var frames=new JsonArray();
        var decoder=new PseudoDisassembler(program);
        var space=program.getAddressFactory().getAddressSpace(target.space());
        for (var step:trace.steps()) {
            try {
                var address=space.getAddress(step.input().pc());
                var instruction=decoder.disassemble(address);
                var frame=new JsonObject();
                frame.addProperty("pc",hex(address.getOffset()));
                var bytes=new JsonArray();
                for (var value:instruction.getBytes()) {
                    bytes.add(Byte.toUnsignedInt(value));
                }
                frame.add("code",bytes);
                var operations=new JsonArray();
                for (var op:instruction.getPcode()) {
                    var item=new JsonObject();
                    item.addProperty("opcode",op.getMnemonic());
                    var inputs=new JsonArray();
                    for (var arg:op.getInputs()) {
                        inputs.add(node(arg));
                    }
                    item.add("inputs",inputs);
                    if (op.getOutput()!=null) {
                        item.add("output",node(op.getOutput()));
                    }
                    operations.add(item);
                }
                frame.add("operations",operations);
                frames.add(frame);
            } catch (UsrException | RuntimeException missing) {
                throw new IOException("Cannot lift instruction #"+step.sequence(),missing);
            }
        }
        data.add("frames",frames);
        var message=packet("explore");
        message.add("query",data);
        return message;
    }

    static Paths read(JsonObject reply) {
        var rows=new ArrayList<Paths.Claim>();
        for (var json:reply.getAsJsonArray("claims")) {
            var value=json.getAsJsonObject();
            var alternative=value.get("alternative");
            Paths.Alternative candidate=null;
            if (!alternative.isJsonNull()) {
                var fields=alternative.getAsJsonArray();
                candidate=new Paths.Alternative(Long.parseUnsignedLong(fields.get(0).getAsString().substring(2),16),
                    Long.parseUnsignedLong(fields.get(1).getAsString().substring(2),16));
            }
            rows.add(new Paths.Claim(value.get("sequence").getAsLong(),offset(value,"pc"),
                offset(value,"observed"),value.get("expression").getAsString(),
                value.get("dependent").getAsBoolean(),candidate));
        }
        String stop=reply.get("stopped").isJsonNull()?"":reply.get("stopped").getAsString();
        return new Paths(reply.get("through").getAsLong(),stop,rows);
    }
}
