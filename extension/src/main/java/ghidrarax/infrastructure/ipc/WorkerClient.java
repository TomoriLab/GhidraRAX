package ghidrarax.infrastructure.ipc;

import static ghidrarax.application.execution.Model.*;
import static ghidrarax.infrastructure.ipc.Messages.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidrarax.application.execution.Session;
import ghidrarax.application.process.GuestOptions;
import ghidrarax.application.process.ProcessReport;
import ghidrarax.application.records.Recording.Proof;
import java.util.HexFormat;
import ghidrarax.application.execution.NativePort;
import ghidrarax.application.execution.InstrumentedGuest.Effects;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/** Only one request is outstanding on the host channel. UI events never consume its reply. */
public final class WorkerClient implements NativePort {
    private final Process process;
    private final DataOutputStream output;
    private final LinkedBlockingQueue<JsonObject> replies = new LinkedBlockingQueue<>();
    private final long timeout;
    private long session;
    private long run;
    private long request;
    private long active;
    private JsonObject recovered;
    private int sent;
    private int pendingBytes;

    public WorkerClient(Path executable, String metadata, Consumer<Location> listing,
            Consumer<String> presented) throws IOException {
        this(Frames.JSON.fromJson(metadata,JsonObject.class),new ProcessBuilder(executable.toString())
            .redirectError(ProcessBuilder.Redirect.INHERIT).start(),listing,presented,3000);
    }

    WorkerClient(JsonObject info,Process process,Consumer<Location> listing,Consumer<String> presented,
            long timeout) throws IOException {
        this.process = process;
        this.timeout = timeout;
        output = new DataOutputStream(process.getOutputStream());
        Thread.ofVirtual().name("GhidraRAX reader").start(() -> read(listing,presented));
        try {
            var hello = packet("hello");
            hello.addProperty("role","host");
            hello.add("build",info);
            hello.add("capabilities", Frames.JSON.toJsonTree(List.of("masked-values","step-history")));
            JsonObject answer = exchange(hello,"hello");
            if (!info.equals(answer.get("build")) || !"worker".equals(answer.get("role").getAsString())
                    || !answer.getAsJsonArray("capabilities").asList().containsAll(
                           hello.getAsJsonArray("capabilities").asList())) {
                throw new IOException("Worker build or capabilities differ");
            }
        } catch (IOException | RuntimeException failure) {
            close();
            throw failure;
        }
    }

    private void read(Consumer<Location> listing, Consumer<String> presented) {
        try (var input = new DataInputStream(process.getInputStream())) {
            while (true) {
                var message = Frames.read(input);
                switch (message.get("op").getAsString()) {
                    case "listing" -> listing.accept(location(message));
                    case "presented" -> presented.accept(message.get("backend").getAsString());
                    default -> replies.add(message);
                }
            }
        } catch (IOException | RuntimeException failure) {
            var closed = packet("error");
            closed.addProperty("reason", "Disconnected: " + failure);
            replies.add(closed);
        }
    }

    private JsonObject exchange(JsonObject packet, String expected) throws IOException {
        sent=Frames.write(output,packet);
        try {
            JsonObject answer = replies.poll(timeout, TimeUnit.MILLISECONDS);
            // The original acknowledgement can race its status query. At most
            // one previously validated duplicate may precede the next response.
            if (recovered != null && recovered.equals(answer)
                    && !"query".equals(packet.get("op").getAsString())) {
                answer = replies.poll(timeout, TimeUnit.MILLISECONDS);
            }
            recovered = null;
            if (answer == null) {
                throw new SocketTimeoutException("Worker response timed out");
            }
            String result = answer.get("op").getAsString();
            if (result.equals("error")) {
                String reason = answer.get("reason").getAsString();
                if ("Storage".equals(reason)) {
                    throw new Session.StorageFailure();
                }
                throw new IOException(reason);
            }
            if (!expected.equals(result)) {
                throw new IOException("Expected " + expected + ", received " + result);
            }
            return answer;
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            throw new IOException(error);
        }
    }

    private JsonObject keyed(String type, long requestId) {
        var message = packet(type);
        var key = new JsonObject();
        key.addProperty("session",session);
        key.addProperty("run",run);
        key.addProperty("request",requestId);
        message.add("key",key);
        return message;
    }

    @Override public Snapshot open(Target selection) throws IOException {
        session = selection.session();
        run = 1;
        var message = packet("open");
        message.add("target",target(selection));
        message.addProperty("run",run);
        return snapshot(exchange(message,"snapshot"));
    }

    public ghidrarax.application.analysis.Paths paths(ghidra.program.model.listing.Program program,
            Target target, Snapshot snapshot, String symbol,long first,int count) throws IOException {
        var request=PathCodec.request(program,target,snapshot,symbol,first,count);
        return PathCodec.read(exchange(request,"paths"));
    }

    private JsonObject scoped(String op) {
        var request=packet(op);
        request.addProperty("session",session);
        request.addProperty("run",run);
        return request;
    }

    public void upload(String path,byte[] bytes) throws IOException,java.security.GeneralSecurityException {
        var digest=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes));
        for (int start=0;start<bytes.length;start+=131072) {
            var data=scoped("file_part");
            data.addProperty("path",path);
            data.addProperty("digest",digest);
            data.addProperty("size",bytes.length);
            data.addProperty("offset",start);
            data.addProperty("bytes",HexFormat.of().formatHex(bytes,start,Math.min(bytes.length,start+131072)));
            exchange(data,"ok");
        }
    }

    public ProcessReport boot(String entry,GuestOptions settings) throws IOException {
        var message=scoped("boot");
        message.addProperty("program",entry);
        message.add("arguments",Frames.JSON.toJsonTree(settings.arguments().lines().toList()));
        message.add("environment",Frames.JSON.toJsonTree(settings.environment().lines().toList()));
        message.addProperty("stdin",HexFormat.of().formatHex(settings.input().getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        message.addProperty("limit",128L<<20);
        message.addProperty("seed",hex(settings.seed()));
        return new ProcessCodec(exchange(message,"snapshot")).report();
    }

    public String processEvidence(Snapshot trace) throws IOException,java.security.GeneralSecurityException {
        var response=exchange(packet("status"),"snapshot");
        var view=response.getAsJsonObject("view");
        if (view.get("version").getAsLong()!=trace.version()) {
            throw new IOException("Guest output changed while recording");
        }
        var guest=view.getAsJsonObject("process");
        var text=new StringBuilder(new ProcessCodec(response).report().text());
        for (var stream:List.of("stdout","stderr")) {
            int length=guest.get(stream+"_len").getAsInt();
            text.append("\n").append(stream).append(" SHA-256   ")
                .append(consoleDigest(stream,trace.confirmed(),length));
        }
        return text.toString();
    }

    // The UI tail is UTF-8 text. Verify all bytes, including invalid UTF-8 and earlier chunks.
    String consoleDigest(String stream,long through,int length)
            throws IOException,java.security.GeneralSecurityException {
        java.util.Objects.checkFromIndexSize(0,length,1<<20);
        var digest=java.security.MessageDigest.getInstance("SHA-256");
        for (int offset=0;offset<length;offset+=65536) {
            var request=packet("read_console");
            var slice=new JsonObject();
            slice.add("id",identifier(through));
            slice.addProperty("stream",stream);
            slice.addProperty("offset",offset);
            request.add("slice",slice);
            var block=exchange(request,"console_chunk");
            var bytes=HexFormat.of().parseHex(block.get("bytes").getAsString());
            if (!slice.equals(block.get("slice")) || bytes.length!=Math.min(65536,length-offset)) {
                throw new IOException("Guest output chunk mismatch");
            }
            digest.update(bytes);
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    public ProcessReport advance(int limit) throws IOException {
        var requestMessage=keyed("advance",++request);
        requestMessage.addProperty("limit",limit);
        return new ProcessCodec(exchange(requestMessage,"snapshot")).report();
    }

    private JsonObject identifier(long sequence) {
        var id=new JsonObject();
        id.addProperty("session",session);
        id.addProperty("run",run);
        id.addProperty("sequence",sequence);
        return id;
    }

    private JsonObject at(String operation,long sequence) {
        var message=packet(operation);
        message.add("id",identifier(sequence));
        return message;
    }

    public Snapshot reviewWindow(Snapshot snapshot,Location selection) {
        if (selection.sequence()<=snapshot.confirmed()-snapshot.steps().size()) {
            try {
                return page(selection.sequence());
            } catch (IOException missing) {
                // A missing window cannot authorize a jump. The visible rows are still valid.
                return snapshot;
            }
        }
        return snapshot;
    }

    public void describe(String title,String navigation) throws IOException {
        var message=scoped("describe");
        message.addProperty("title",title);
        message.addProperty("navigation",navigation);
        exchange(message,"ok");
    }

    public boolean feedback(String title,long expected,long pc,boolean success) {
        if (run!=expected) {
            return false;
        }
        try {
            describe(title,(success?"Listing  ":"Unavailable  ")+hex(pc));
            return true;
        } catch (IOException disconnected) {
            return false;
        }
    }

    public Snapshot page(long sequence) throws IOException {
        return snapshot(exchange(at("page",sequence),"snapshot"));
    }

    public Proof proof(long sequence) throws IOException {
        var message=at("audit",sequence);
        var reply=exchange(message,"evidence");
        if (!message.get("id").equals(reply.get("id"))) {
            throw new IOException("Evidence belongs to another step");
        }
        return new Proof(sequence,reply.get("entered").getAsInt(),reply.get("returned").getAsInt(),
            reply.get("monitored").getAsBoolean(),reply.get("executions").getAsInt(),
            reply.get("applications").getAsInt(),List.of(Frames.JSON.fromJson(reply.get("writes"),String[].class)),
            List.of(Frames.JSON.fromJson(reply.get("loads"),String[].class)));
    }

    public String memory() throws IOException {
        var message=packet("inspect_memory");
        message.addProperty("session",session);
        message.addProperty("run",run);
        var result=exchange(message,"findings");
        var lines=Frames.JSON.fromJson(result.get("lines"),String[].class);
        return "Memory evidence   "+lines.length+" / "+result.get("total").getAsInt()+
            " in this run\n"+String.join("\n",lines)+"\n";
    }

    public Snapshot prepare(ghidrarax.application.cpu.CpuImage image) throws IOException {
        var message=keyed("prepare",++request);
        message.add("config",configuration(image));
        Snapshot result=snapshot(exchange(message,"snapshot"));
        run=result.run();
        return result;
    }

    public void inputs(List<Cell> inputs) throws IOException {
        var message = packet("inputs");
        message.addProperty("session",session);
        message.addProperty("run",run);
        message.add("manual",Frames.JSON.toJsonTree(inputs.stream().map(Cell::name).toList()));
        exchange(message,"ok");
    }

    @Override public Snapshot request(String command) throws IOException {
        var message = keyed("request",++request);
        message.addProperty("command",command);
        Snapshot result = snapshot(exchange(message,"snapshot"));
        run = result.run();
        if (!command.equals("cancel")) {
            active = request;
            pendingBytes=0;
        }
        return result;
    }

    @Override public Step decide(long sequence, Input before) throws IOException {
        var message = keyed("decide",active);
        message.addProperty("sequence",sequence);
        message.add("input",input(before));
        JsonObject response = exchange(message,"decision");
        if (!message.get("key").equals(response.get("key"))) {
            throw new IOException("Stale decision");
        }
        var step=step(response.getAsJsonObject("step"));
        var reads=new java.util.ArrayList<Read>();
        for (var row:response.getAsJsonArray("synthetic_reads")) {
            var fields=row.getAsJsonArray();
            reads.add(new Read(Long.parseUnsignedLong(fields.get(0).getAsString().substring(2),16),
                fields.get(1).getAsInt()));
        }
        return new Step(step.sequence(),step.input(),step.change(),reads);
    }

    @Override public void applied(Step step) throws IOException {
        var message = keyed("applied",active);
        message.add("step",step(step));
        exchange(message,"ok");
    }

    @Override public boolean observed(Step actual,Effects effects) throws IOException {
        var message = keyed("observed",active);
        message.add("step",step(actual));
        message.addProperty("monitored",effects.monitored());
        message.addProperty("applications",effects.applications());
        message.addProperty("executions",effects.executions());
        message.add("loads",Frames.JSON.toJsonTree(effects.loads()));
        message.add("writes",Frames.JSON.toJsonTree(effects.writes()));
        var result = exchange(message,"verified");
        int expected = "rust_port".equals(actual.change().route()) ? 1 : 0;
        if (!message.get("key").equals(result.get("key")) ||
            result.get("sequence").getAsLong()!=actual.sequence() ||
            result.get("entered").getAsInt()!=expected || result.get("returned").getAsInt()!=expected) {
            throw new IOException("Invalid execution evidence");
        }
        // The observed envelope is larger than the corresponding row in a save.
        // The worker caps each decision at half a frame including its envelope.
        pendingBytes+=sent;
        return pendingBytes>=Frames.MAX/2-1024;
    }

    @Override public void abandon(long sequence) throws IOException {
        var message = keyed("abandon",active);
        message.addProperty("sequence",sequence);
        exchange(message,"ok");
    }

    private JsonObject receipt(JsonObject message, long first, long last) throws IOException {
        var reply = exchange(message,"receipt");
        if (!message.get("key").equals(reply.get("key")) ||
                first != reply.get("first").getAsLong() || last != reply.get("last").getAsLong()) {
            throw new IOException("Acknowledgement for a different batch");
        }
        return reply;
    }

    @Override public void save(long version, List<Step> steps, String stop) throws IOException {
        var message = keyed("save",active);
        message.addProperty("version",version);
        var rows = new JsonArray();
        for (Step row : steps) {
            rows.add(step(row));
        }
        message.add("steps",rows);
        message.addProperty("stop",stop);
        pendingBytes=0;
        receipt(message,steps.getFirst().sequence(),steps.getLast().sequence());
    }

    @Override public void query(long first, long last) throws IOException {
        var message = keyed("query",active);
        message.addProperty("first",first);
        message.addProperty("last",last);
        recovered = receipt(message,first,last);
    }

    @Override public void restored(long pc, long through) throws IOException {
        var message = keyed("restored",active);
        message.addProperty("pc",hex(pc));
        message.addProperty("through",through);
        exchange(message,"ok");
    }

    @Override public void end(String reason) throws IOException {
        var message = keyed("end",active);
        message.addProperty("reason",reason);
        exchange(message,"snapshot");
    }

    @Override public Snapshot status() throws IOException {
        return snapshot(exchange(packet("status"),"snapshot"));
    }

    @Override public void inspect() throws IOException {
        exchange(packet("show"),"ok");
    }

    @Override public void invalidate() throws IOException {
        exchange(packet("invalidate"),"snapshot");
    }

    @Override public void close() {
        try {
            output.close();
            if (!process.waitFor(2,TimeUnit.SECONDS)) {
                process.destroyForcibly();
            }
        } catch (IOException failure) {
            process.destroyForcibly();
        } catch (InterruptedException stopped) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
        }
    }
}
