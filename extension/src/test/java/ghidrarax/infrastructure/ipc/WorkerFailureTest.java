package ghidrarax.infrastructure.ipc;

import static ghidrarax.application.execution.Model.*;
import static org.junit.jupiter.api.Assertions.*;

import com.google.gson.JsonObject;
import ghidrarax.application.execution.Session;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

public final class WorkerFailureTest {
    private static final String HELLO = """
        {"op":"hello","role":"worker","build":{},"capabilities":["masked-values","step-history"]}
        """;
    private static final String KEY = """
        {"session":0,"run":0,"request":0}
        """;
    private static final String RECEIPT = """
        {"op":"receipt","key":%s,"first":1,"last":2,"version":1}
        """.formatted(KEY);

    @Test public void staleOrLostReviewRepliesCannotMoveTheSelection() throws Exception {
        var visible=new Snapshot(71,87,3,"Paused",32,List.of());
        var request=new Location(1,71,1,"program",1,"ram",32);
        var error="{\"op\":\"error\",\"reason\":\"Stale\"}";
        try (var client=new Peer(HELLO,error,error,"{\"op\":\"ok\"}").start()) {
            assertSame(visible,client.reviewWindow(visible,request));
            assertFalse(client.feedback("Program",71,12,false));
            assertFalse(client.feedback("Program",0,12,false));
            assertTrue(client.feedback("Program",0,12,true));
        }
    }

    private String chunk(int offset,String hex) {
        return """
            {"op":"console_chunk","slice":{"id":{"session":0,"run":0,"sequence":3},
            "stream":"stdout","offset":%d},"bytes":"%s"}
            """.formatted(offset,hex);
    }

    @Test public void consoleEvidenceRejectsStaleTruncatedAndReorderedBlocks() throws Exception {
        var snapshot=new Snapshot(0,3,3,"Paused",32,List.of());
        try (var host=new Peer(HELLO,"{\"op\":\"snapshot\",\"view\":{\"version\":2}}").start()) {
            assertThrows(IOException.class,()->host.processEvidence(snapshot));
        }
        for (String block:List.of(chunk(1,"ff"),chunk(0,""))) {
            try (var host=new Peer(HELLO,block).start()) {
                assertThrows(IOException.class,()->host.consoleDigest("stdout",3,1));
            }
        }
        var raw=new byte[65537];
        raw[0]=(byte)0xff;
        raw[65536]=(byte)0x80;
        String first=java.util.HexFormat.of().formatHex(raw,0,65536);
        try (var host=new Peer(HELLO,chunk(0,first),chunk(65536,"80")).start()) {
            var digest=java.security.MessageDigest.getInstance("SHA-256");
            assertEquals(java.util.HexFormat.of().formatHex(digest.digest(raw)),host.consoleDigest("stdout",3,65537));
        }
    }

    @Test public void archivingRejectsForeignOrMissingRows() throws Exception {
        String snapshot="""
            {"op":"snapshot","view":{"run":5,"version":8,"confirmed":1,"pc":"0x0000000000000000",
                "state":"Paused","steps":[],"notes":[]}}
            """;
        for (var tail:List.of(new Snapshot(5,1,8,"Paused",0,List.of()),
            new Snapshot(5,1,9,"Paused",0,List.of()),new Snapshot(6,1,8,"Paused",0,List.of()))) {
            try (var host=new Peer(HELLO,snapshot).start()) {
                assertThrows(IOException.class,()->ghidrarax.infrastructure.records.Capture.history(host,tail));
            }
        }
        try (var host=new Peer(HELLO,"{\"op\":\"evidence\",\"id\":{}}").start()) {
            assertThrows(IOException.class,()->host.proof(5));
            var empty=new Snapshot(1,0,0,"Ready",0,List.of());
            assertThrows(IllegalArgumentException.class,()->ghidrarax.infrastructure.records.Capture.history(host,empty));
        }
    }

    private static final class Peer extends Process {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        final CountDownLatch release = new CountDownLatch(1);
        int closeMode;
        boolean killed;

        Peer(String... replies) throws IOException {
            for (String data : replies) {
                Frames.write(new DataOutputStream(bytes), Frames.JSON.fromJson(data,JsonObject.class));
            }
        }

        WorkerClient start() throws IOException {
            return new WorkerClient(new JsonObject(),this,ignored -> {},ignored -> {},250);
        }

        @Override public OutputStream getOutputStream() {
            return new ByteArrayOutputStream() {
                @Override public void close() throws IOException {
                    release.countDown();
                    if (closeMode == 1) { throw new IOException("broken writer"); }
                }
            };
        }
        @Override public InputStream getInputStream() {
            var input = new ByteArrayInputStream(bytes.toByteArray());
            return new InputStream() {
                @Override public int read() throws IOException {
                    int next = input.read();
                    if (next == -1) {
                        try {
                            release.await();
                        } catch (InterruptedException error) {
                            throw new IOException(error);
                        }
                    }
                    return next;
                }
                @Override public void close() throws IOException {
                    throw new IOException("reader already gone");
                }
            };
        }
        @Override public InputStream getErrorStream() { return InputStream.nullInputStream(); }
        @Override public int waitFor() { return 0; }
        @Override public boolean waitFor(long timeout,TimeUnit unit) throws InterruptedException {
            if (closeMode == 2) { throw new InterruptedException("test interrupt"); }
            return closeMode != 3;
        }
        @Override public int exitValue() { return 0; }
        @Override public void destroy() { killed = true; }
    }

    @Test public void requiresTheRightProcessAndCapabilities() throws Exception {
        for (String bad : List.of(HELLO.replace("worker","host"),
                HELLO.replace("masked-values","no-masks"), HELLO.replace("{}", "{\"x\":1}"),
                HELLO.replace("hello","other"))) {
            var process = new Peer(bad);
            assertThrows(IOException.class,process::start);
        }
        try (var peer = new Peer(HELLO,"{\"op\":\"error\",\"reason\":\"Storage\"}").start()) {
            assertThrows(Session.StorageFailure.class,peer::status);
        }
    }

    @Test public void refusesAlteredKeysAndBatchBounds() throws Exception {
        for (String wrong : List.of(RECEIPT.replace("\"session\":0","\"session\":1"),
                RECEIPT.replace("\"first\":1","\"first\":2"),RECEIPT.replace("\"last\":2","\"last\":3"))) {
            try (var peer = new Peer(HELLO,wrong).start()) {
                assertThrows(IOException.class,()->peer.query(1,2));
            }
        }
        try (var peer = new Peer(HELLO,"{\"op\":\"decision\",\"key\":{}}","{\"op\":\"ok\"}").start()) {
            assertThrows(IOException.class,()->peer.decide(2,new Input(1,List.of(),List.of())));
            peer.restored(0,0);
        }
    }

    @Test public void timeoutInterruptedWaitAndUnresponsiveChild() throws Exception {
        try (var peer = new Peer(HELLO).start()) {
            assertThrows(SocketTimeoutException.class,peer::status);
            Thread.currentThread().interrupt();
            assertThrows(IOException.class,peer::status);
            assertTrue(Thread.interrupted());
        }
        for (int mode=1;mode<=3;mode++) {
            var process = new Peer(HELLO);
            var client = process.start();
            process.closeMode=mode;
            client.close();
            assertEquals(mode==2,Thread.interrupted());
            assertTrue(process.killed);
        }
    }

    @Test public void lateReceiptAfterRecoveryCannotPoisonTheNextReply() throws Exception {
        try (var peer = new Peer(HELLO,RECEIPT,RECEIPT,RECEIPT,"{\"op\":\"ok\"}").start()) {
            peer.query(1,2);
            peer.query(1,2);
            peer.restored(0,2);
        }
    }

    @Test public void rejectsWrongExecutionWitnesses() throws Exception {
        String verified = """
            {"op":"verified","key":%s,"sequence":3,"entered":1,"returned":1}
            """.formatted(KEY);
        var step=new Step(3,new Input(16,List.of(),List.of()),
            new Change(20,"rust_port","test",List.of()));
        var report=new ghidrarax.application.execution.InstrumentedGuest.Effects(true,0,1,
            List.of("PC"),List.of());
        for (String field : List.of("session","sequence","entered","returned")) {
            String bad=verified.replaceAll(field+"\":[0-9]",field+"\":9");
            try (var peer=new Peer(HELLO,bad,"{\"op\":\"ok\"}").start()) {
                assertThrows(IOException.class,()->peer.observed(step,report));
                peer.abandon(3);
            }
        }
    }
}
