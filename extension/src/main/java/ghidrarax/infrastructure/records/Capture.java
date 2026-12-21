package ghidrarax.infrastructure.records;

import ghidra.program.model.listing.Program;
import ghidra.app.plugin.processors.sleigh.SleighLanguageDescription;
import ghidra.util.task.TaskMonitor;
import ghidrarax.application.execution.Model.Step;
import ghidrarax.application.execution.Model.Note;
import ghidrarax.application.records.Recording.Binary;
import ghidrarax.application.records.Recording.Proof;
import ghidrarax.infrastructure.analysis.FunctionReader;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.security.DigestOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import ghidrarax.application.cpu.CpuImage;
import ghidrarax.application.execution.Model.Snapshot;
import ghidrarax.application.execution.Model.Target;
import ghidrarax.application.process.GuestOptions;
import ghidrarax.application.records.Recording;
import ghidrarax.application.records.Recording.Build;
import ghidrarax.infrastructure.ipc.WorkerClient;
import java.io.IOException;
import java.security.GeneralSecurityException;

public record Capture(Build build) {
    public Recording recording(String label,Program program,Target target,CpuImage initial,GuestOptions linux,
            WorkerClient worker,Snapshot last) throws IOException,GeneralSecurityException {
        requireRevision(program,target);
        var trace=history(worker,last);
        var evidence=new ArrayList<Proof>();
        for (var step:trace.steps()) {
            if (linux==null) {
                evidence.add(worker.proof(step.sequence()));
            } else {
                // A guest system service has no Ghidra instruction invocation.
                evidence.add(new Proof(step.sequence(),0,0,false,0,0,
                    step.change().writes().stream().map(cell->cell.name()).toList(),
                    step.input().reads().stream().map(cell->cell.name()).toList()));
            }
        }
        var space=program.getAddressFactory().getAddressSpace(target.space());
        var function=new FunctionReader().inspect(program,
            space.getAddress(trace.steps().getFirst().input().pc()),TaskMonitor.DUMMY);
        var record=new Recording(UUID.randomUUID().toString(),label,System.currentTimeMillis(),
            build,identify(program,target.program()),target,initial,linux,trace,evidence,contexts(program,trace),
            linux==null?worker.memory():worker.processEvidence(trace),function);
        requireRevision(program,target);
        record.validate();
        return record;
    }

    private static void requireRevision(Program program,Target target) {
        if (program.getModificationNumber()!=target.revision()) {
            throw new IllegalArgumentException("Program changed. Re-run before saving.");
        }
    }

    public static Snapshot history(WorkerClient worker,Snapshot tail) throws IOException {
        List<Step> steps=new ArrayList<>();
        List<Note> notes=new ArrayList<>();
        if (tail.confirmed()==0) {
            throw new IllegalArgumentException("Confirm a step before saving");
        }
        while (steps.size()<tail.confirmed()) {
            int start=steps.size();
            var page=worker.page(start+1L);
            if (tail.run()!=page.run() || tail.version()!=page.version()) {
                throw new IOException("Run changed during save");
            }
            for (int i=0;i<page.steps().size();i++) {
                var row=page.steps().get(i);
                if (row.sequence()==steps.size()+1L) {
                    steps.add(row);
                    notes.add(page.notes().get(i));
                }
            }
            if (start==steps.size()) {
                throw new IOException("Gap in the confirmed trace");
            }
        }
        return new Snapshot(tail.run(),tail.confirmed(),tail.version(),tail.state(),tail.pc(),steps,notes);
    }

    private static List<String> contexts(Program program,Snapshot trace) {
        var space=program.getLanguage().getDefaultSpace();
        var context=program.getProgramContext();
        var base=context.getBaseContextRegister();
        return trace.steps().stream().map(step->Optional.ofNullable(context.getRegisterValue(base,
            space.getAddress(step.input().pc()))).map(value->HexFormat.of().formatHex(value.toBytes()))
            .orElse("unavailable")).toList();
    }

    public static Binary identify(Program program,String instance) throws IOException,GeneralSecurityException {
        var ownership=program.getDomainFile();
        String project=Optional.ofNullable(ownership.getProjectLocator()).map(Object::toString)
            .orElse(instance);
        String origin=Optional.ofNullable(program.getExecutableSHA256())
            .filter(hash->hash.matches("[a-fA-F0-9]{64}")).orElse("unavailable");
        var hex=HexFormat.of();
        var memory=program.getMemory();
        var files=new ArrayList<String>();
        var digest=MessageDigest.getInstance("SHA-256");
        byte[] chunk=new byte[65536];
        for (var file:memory.getAllFileBytes()) {
            long length=file.getSize();
            for (long offset=0;offset<length;offset+=chunk.length) {
                int size=(int)Math.min(chunk.length,length-offset);
                java.util.Objects.checkFromIndexSize(0,size,file.getOriginalBytes(offset,chunk,0,size));
                digest.update(chunk,0,size);
            }
            files.add(hex.formatHex(digest.digest()));
        }
        if (!files.isEmpty()) {
            origin=String.join(",",files);
        }
        var mappings=new ArrayList<String>();
        try (var sink=new DigestOutputStream(OutputStream.nullOutputStream(),digest)) {
            for (var block:memory.getBlocks()) {
                mappings.add(block.getName()+" "+block.getStart()+".."+block.getEnd()+" "+block.getFlags());
                if (block.isInitialized()) {
                    try (var stream=block.getData()) {
                        stream.transferTo(sink);
                    }
                }
            }
        }
        var loaded=hex.formatHex(digest.digest());
        var language=(SleighLanguageDescription)program.getLanguage().getLanguageDescription();
        try (var stream=language.getLanguageFile().getSlaFile().getInputStream();
                var sink=new DigestOutputStream(OutputStream.nullOutputStream(),digest)) {
            stream.transferTo(sink);
        }
        var relocations=new ArrayList<String>();
        program.getRelocationTable().getRelocations().forEachRemaining(item->relocations.add(
            item.getAddress()+" "+item.getType()+" "+item.getStatus()+" "+Arrays.toString(item.getBytes())+
            " "+Arrays.toString(item.getValues())));
        return new Binary(project+"/"+ownership.getFileID(),ownership.getPathname(),origin,
            loaded,program.getImageBase().getOffset(),program.getLanguageID().toString(),
            hex.formatHex(digest.digest()),program.getLanguage().getDefaultSpace().getName(),
            program.getCompilerSpec().getCompilerSpecID().toString(),mappings,relocations);
    }

    public boolean canReplay(Program program,Recording record,String instance) throws IOException,GeneralSecurityException {
        return build.equals(record.build()) && record.binary().equals(identify(program,instance)) &&
            record.contexts().equals(contexts(program,record.trace()));
    }
}
