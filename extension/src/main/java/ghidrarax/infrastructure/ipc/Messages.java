package ghidrarax.infrastructure.ipc;

import static ghidrarax.application.execution.Model.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

final class Messages {
    private static final Set<String> ROUTES = Set.of("fixture", "rust_port", "ghidra",
        "ghidra_corrected", "synthesized");

    private Messages() {}

    static String hex(long value) {
        return String.format(Locale.ROOT, "0x%016x", value);
    }

    static long offset(JsonObject object, String key) {
        String text = object.get(key).getAsString();
        if (!text.matches("0x[0-9a-fA-F]{16}")) {
            throw new IllegalArgumentException("Expected fixed-width unsigned hex");
        }
        return Long.parseUnsignedLong(text.substring(2), 16);
    }

    static JsonObject packet(String op) {
        JsonObject packet = new JsonObject();
        packet.addProperty("op",op);
        return packet;
    }

    static JsonObject target(Target value) {
        JsonObject data = Frames.JSON.toJsonTree(value).getAsJsonObject();
        data.addProperty("start", hex(value.start()));
        data.addProperty("end", hex(value.end()));
        data.addProperty("address_bits",64);
        data.addProperty("byte_order","little");
        return data;
    }

    static JsonObject configuration(ghidrarax.application.cpu.CpuImage image) {
        var config=new JsonObject();
        config.addProperty("pc",hex(image.pc()));
        config.addProperty("memory_limit",image.limit());
        config.addProperty("function",image.function());
        config.addProperty("user_mode",image.userMode());
        var regions=new JsonArray();
        for (var region:image.regions()) {
            var item=new JsonObject();
            item.addProperty("base",hex(region.base()));
            item.addProperty("size",region.size());
            item.addProperty("read",region.read());
            item.addProperty("write",region.write());
            regions.add(item);
        }
        config.add("regions",regions);
        var calls=new JsonArray();
        for (var call:image.calls()) {
            var item=new JsonObject();
            item.addProperty("address",hex(call.address()));
            item.addProperty("name",call.name());
            if (call.stub()!=null) {
                var stub=new JsonObject();
                stub.addProperty("result",hex(call.stub().result()));
                var writes=new JsonArray();
                for (var patch:call.stub().writes()) {
                    var write=new JsonObject();
                    write.addProperty("address",hex(patch.address()));
                    write.addProperty("size",patch.size());
                    write.addProperty("bits",hex(patch.bits()));
                    writes.add(write);
                }
                stub.add("writes",writes);
                item.add("stub",stub);
            }
            calls.add(item);
        }
        config.add("calls",calls);
        var sources=new JsonArray();
        new java.util.TreeMap<>(image.sources()).forEach((name,source)->
            sources.add(Frames.JSON.toJsonTree(List.of(name,source))));
        config.add("sources",sources);
        return config;
    }

    static JsonArray cells(List<Cell> cells) {
        var array = new JsonArray();
        for (Cell cell : cells) {
            var item = new JsonObject();
            item.addProperty("name",cell.name());
            item.addProperty("version",cell.version());
            var data = new JsonObject();
            data.addProperty("bits",hex(cell.bits()));
            data.addProperty("known",hex(cell.known()));
            data.addProperty("width",cell.width());
            data.add("unknown",Frames.JSON.toJsonTree(cell.unknown()));
            item.add("value",data);
            array.add(item);
        }
        return array;
    }

    static List<Cell> cells(JsonArray values) {
        var result = new ArrayList<Cell>();
        for (JsonElement entry : values) {
            var item = entry.getAsJsonObject();
            var value = item.getAsJsonObject("value");
            result.add(new Cell(item.get("name").getAsString(), item.get("version").getAsLong(),
                value.get("width").getAsInt(), offset(value,"bits"),offset(value,"known"),
                List.of(Frames.JSON.fromJson(value.get("unknown"),Range[].class))));
        }
        return result;
    }

    static JsonObject input(Input value) {
        var data = new JsonObject();
        data.addProperty("pc",hex(value.pc()));
        data.add("code", Frames.JSON.toJsonTree(value.code()));
        data.add("reads", cells(value.reads()));
        return data;
    }

    static JsonObject step(Step value) {
        JsonObject data = new JsonObject();
        data.addProperty("sequence",value.sequence());
        data.add("input",input(value.input()));
        var delta = new JsonObject();
        delta.addProperty("next_pc",hex(value.change().nextPc()));
        delta.addProperty("route",value.change().route());
        delta.addProperty("rule",value.change().rule());
        delta.add("writes",cells(value.change().writes()));
        data.add("change",delta);
        return data;
    }

    static Step step(JsonObject data) {
        var input = data.getAsJsonObject("input");
        var delta = data.getAsJsonObject("change");
        var route = delta.get("route").getAsString();
        if (!ROUTES.contains(route)) {
            throw new IllegalArgumentException("Unregistered execution route");
        }
        return new Step(data.get("sequence").getAsLong(),
            new Input(offset(input,"pc"), List.of(Frames.JSON.fromJson(input.get("code"),Integer[].class)),
                cells(input.getAsJsonArray("reads"))),
            new Change(offset(delta,"next_pc"),route,delta.get("rule").getAsString(),
                cells(delta.getAsJsonArray("writes"))));
    }

    static Snapshot snapshot(JsonObject reply) {
        var view = reply.getAsJsonObject("view");
        var steps = new ArrayList<Step>();
        for (JsonElement row : view.getAsJsonArray("steps")) {
            steps.add(step(row.getAsJsonObject()));
        }
        return new Snapshot(view.get("run").getAsLong(),view.get("confirmed").getAsLong(),
            view.get("version").getAsLong(), view.get("state").getAsString(),
            offset(view,"pc"), steps,List.of(Frames.JSON.fromJson(view.get("notes"),Note[].class)));
    }

    static Location location(JsonObject reply) {
        var id = reply.getAsJsonObject("id");
        return new Location(id.get("session").getAsLong(),id.get("run").getAsLong(),
            id.get("sequence").getAsLong(),reply.get("program").getAsString(),
            reply.get("revision").getAsLong(),reply.get("space").getAsString(),
            offset(reply,"pc"));
    }
}
