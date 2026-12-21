package ghidrarax.infrastructure.ipc;

import static ghidrarax.infrastructure.ipc.Messages.*;

import com.google.gson.JsonObject;
import ghidrarax.application.process.ProcessReport;
import ghidrarax.application.process.ProcessReport.CallSite;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;

record ProcessCodec(JsonObject response) {
    ProcessReport report() {
        var view=snapshot(response);
        var guest=response.getAsJsonObject("view").getAsJsonObject("process");
        var sites=new ArrayList<CallSite>();
        var text=new StringBuilder("Virtual Linux   ").append(guest.get("used")).append(" bytes mapped   ")
            .append("threads ").append(guest.get("active")).append('\n');
        for (var entry:guest.getAsJsonArray("modules")) {
            var module=entry.getAsJsonObject();
            text.append(module.get("path").getAsString()).append("   base ").append(module.get("base").getAsString())
                .append("   entry ").append(module.get("entry").getAsString()).append('\n')
                .append("SHA-256   ").append(module.get("digest").getAsString()).append('\n');
        }
        for (var row:guest.getAsJsonArray("calls")) {
            var call=row.getAsJsonObject();
            var site=new CallSite(call.get("sequence").getAsLong(),offset(call,"pc"),call.get("name").getAsString());
            sites.add(site);
            var args=new ArrayList<String>();
            call.getAsJsonArray("arguments").forEach(n->args.add("0x"+
                Long.toHexString(Long.parseUnsignedLong(n.getAsString().substring(2),16))));
            text.append("\nT").append(call.get("tid")).append("   ").append(site)
                .append("   [").append(call.get("number")).append("] (").append(String.join(", ",args))
                .append(")  →  ").append(call.get("result").isJsonNull()?"no return":call.get("result").getAsString())
                .append("\n    signal mask ").append(call.get("mask").getAsString())
                .append("   pending ").append(call.get("pending").getAsString());
        }
        if (!guest.get("fault").isJsonNull()) {
            text.append("\nStopped at [PC, syscall]   ").append(guest.get("fault"));
        }
        for (String stream:java.util.List.of("stdout","stderr")) {
            var bytes=HexFormat.of().parseHex(guest.get(stream).getAsString());
            text.append("\n\n").append(stream).append("   last ").append(bytes.length).append(" of ")
                .append(guest.get(stream+"_len")).append(" bytes\n").append(new String(bytes,StandardCharsets.UTF_8));
        }
        return new ProcessReport(view,text.toString(),sites);
    }
}
