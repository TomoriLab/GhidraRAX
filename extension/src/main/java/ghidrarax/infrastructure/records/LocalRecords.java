package ghidrarax.infrastructure.records;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.Strictness;
import com.google.gson.TypeAdapter;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonWriter;
import ghidrarax.application.records.Recording;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Keep every save and migration separate. Record files are data and never convey edit authority. */
public record LocalRecords(Path directory) {
    private static final int MAX=64<<20;
    private static final TypeAdapter<Long> WORD=new TypeAdapter<Long>() {
        @Override public void write(JsonWriter out,Long value) throws IOException {
            out.value("0x"+HexFormat.of().toHexDigits(value.longValue()));
        }
        @Override public Long read(JsonReader in) throws IOException {
            String text=in.nextString();
            if (!text.matches("0x[0-9a-f]{16}")) {
                throw new IOException("Expected unsigned 64-bit hex");
            }
            return Long.parseUnsignedLong(text.substring(2),16);
        }
    }.nullSafe();
    private static final Gson JSON=new GsonBuilder().setStrictness(Strictness.STRICT).serializeNulls()
        .registerTypeAdapter(long.class,WORD).registerTypeAdapter(Long.class,WORD).create();

    public record Index(List<Recording> entries,List<String> warnings) {
        public Index {entries=List.copyOf(entries);warnings=List.copyOf(warnings);}
    }

    public static String digest(byte[] bytes) throws GeneralSecurityException {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    String encode(Recording value) {return JSON.toJson(value);}

    private Recording decode(Path file,int version) throws IOException,GeneralSecurityException {
        try (var input=Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes=input.readNBytes(MAX+1);
            checkLength(bytes.length);
            var header=JSON.fromJson(new String(bytes,StandardCharsets.UTF_8),JsonObject.class);
            if (!header.get("schema_version").toString().equals(Integer.toString(version))) {
                throw new IOException("Unsupported record version. Migrate a draft copy first.");
            }
            var data=header.getAsJsonObject("analysis");
            if (version==1) {
                if (!header.keySet().equals(Set.of("analysis","schema_version","sha256")) ||
                        !digest(JSON.toJson(data).getBytes(StandardCharsets.UTF_8)).equals(header.get("sha256").getAsString())) {
                    throw new IOException("Recording integrity check failed");
                }
            } else if (!header.keySet().equals(Set.of("analysis","schema_version"))) {
                throw new IOException("Unexpected draft fields");
            }
            var value=JSON.fromJson(data,Recording.class);
            value.validate();
            if (!data.equals(JSON.toJsonTree(value))) {
                throw new IOException("Missing, converted or unknown fields");
            }
            return value;
        } catch (RuntimeException malformed) {
            throw new IOException("Invalid recording",malformed);
        }
    }

    static void checkLength(int size) throws IOException {
        if (size>MAX) {
            throw new IOException("Record exceeds 64 MiB");
        }
    }

    public Recording.Build build(Path home) throws IOException,GeneralSecurityException {
        var info=JSON.fromJson(Files.readString(home.resolve("data/build-info.json")),JsonObject.class);
        var provenance=Files.readAllBytes(home.resolve("licenses/third-party.toml"));
        return new Recording.Build(info.get("product_version").getAsString(),info.get("build_id").getAsString(),
            info.get("source_revision").getAsString(),info.get("ghidra_version").getAsString(),
            info.get("protocol_version").getAsInt(),info.get("schema_version").getAsInt(),
            "cpu-1 / functions-1 / bounded-paths-1 / linux-1",digest(provenance));
    }

    public Path export(String text,boolean yara) throws IOException {
        Files.createDirectories(directory);
        var file=directory.resolve(java.util.UUID.randomUUID()+(yara?".yar":".md"));
        return Files.writeString(file,text,StandardCharsets.UTF_8,java.nio.file.StandardOpenOption.CREATE_NEW);
    }

    public Recording read(Path file) throws IOException,GeneralSecurityException {
        return decode(file,1);
    }

    public Path save(Recording recording) throws IOException,GeneralSecurityException {
        recording.validate();
        var header=new JsonObject();
        header.addProperty("schema_version",1);
        header.add("analysis",JSON.toJsonTree(recording));
        header.addProperty("sha256",digest(encode(recording).getBytes(StandardCharsets.UTF_8)));
        byte[] bytes=JSON.toJson(header).getBytes(StandardCharsets.UTF_8);
        checkLength(bytes.length);
        Files.createDirectories(directory);
        var dest=directory.resolve(recording.id()+".rax.json");
        var temp=Files.createTempFile(directory,".rax-",".part");
        try {
            Files.write(temp,bytes);
            verifyCopy(recording,read(temp));
            return Files.createLink(dest,temp);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    static void verifyCopy(Recording expected,Recording actual) throws IOException {
        if (!expected.equals(actual)) {
            throw new IOException("Reopened recording does not match");
        }
    }

    public Path migrate(Path file) throws IOException,GeneralSecurityException {
        return save(decode(file,0));
    }

    public Index search(String query,Recording.Binary scope) throws IOException,GeneralSecurityException {
        var matches=new ArrayList<Recording>();
        var warnings=new ArrayList<String>();
        if (Files.isDirectory(directory)) {
            try (var files=Files.list(directory)) {
                for (var file:files.filter(p->p.getFileName().toString().endsWith(".rax.json")).sorted().toList()) {
                    try {
                        var record=read(file);
                        var text=record.label()+" "+record.binary().path()+" "+record.findings();
                        if ((scope==null || scope.equals(record.binary())) &&
                                text.toLowerCase(Locale.ROOT).contains(query.toLowerCase(Locale.ROOT))) {
                            matches.add(record);
                        }
                    } catch (IOException rejected) {
                        warnings.add(file.getFileName()+" · "+rejected.getMessage());
                    }
                }
            }
        }
        return new Index(matches,warnings);
    }

    public List<Recording> find(String query,Recording.Binary scope) throws IOException,GeneralSecurityException {
        return search(query,scope).entries();
    }
}
