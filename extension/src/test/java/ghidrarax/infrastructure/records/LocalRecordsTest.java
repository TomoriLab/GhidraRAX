package ghidrarax.infrastructure.records;

import static ghidrarax.application.execution.Model.*;
import static ghidrarax.application.records.Recording.*;
import static org.junit.jupiter.api.Assertions.*;

import ghidrarax.application.cpu.CpuImage;
import ghidrarax.application.records.Recording;
import ghidrarax.application.records.Reports;
import ghidrarax.application.records.Reports.Section;
import ghidrarax.application.analysis.FunctionReport;
import java.util.Set;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

public final class LocalRecordsTest {
    @TempDir Path folder;
    private static final long PC=0x8000000000000000L;
    private static final String SHA="a".repeat(64);
    private static final Build BUILD=new Build("0.1.0-dev","local","abc","12.2",1,1,"rules-1",SHA);
    private static final String X86="x86:LE:64:default";
    private static final Target TARGET=new Target(7,"live",41,X86,"ram",PC,PC+16);
    private static final Binary SUBJECT=new Binary("project","/test","unavailable",SHA,PC,X86,SHA,"ram",
        "gcc",List.of("rx"),List.of("none"));
    private static Recording sample(String id,Binary file) {
        var source=new Cell("RAX",1,64,0x0020_0000_0000_0001L,0xffff_ffff_ffff_ff0fL,
            List.of(new Range(4,2,"missing_input"),new Range(6,2,"arch_undefined")));
        var first=new Input(PC,List.of(0xb0,1),List.of(source));
        var step=new Step(1,first,new Change(PC+2,"ghidra","mov.al",List.of(Cell.constant("RAX",64,-1L))));
        var trace=new Snapshot(8,1,3,"Paused",PC+2,List.of(step),List.of(
            new Note(1,null,null,null,List.of("RAX (manual)"),1,List.of("RAX"))));
        var proof=new Proof(1,0,0,true,1,1,List.of("RAX","PC"),List.of());
        return new Recording(id,"alpha",1,BUILD,file,TARGET,CpuImage.initial(TARGET,List.of(source)),
            null,trace,List.of(proof),List.of("default"),"branch text",null);
    }
    private static final String ONE="f11fed90-bce6-42bb-a62f-6763ba923aaa";
    private static final String TWO="90b21aa0-2d49-4587-a30a-afb51ea0cbbf";

    @Test public void fixedWidthWordsAreNeverRoundedAndSessionsNeverCollide() throws Exception {
        var store=new LocalRecords(folder.resolve("records"));
        var a=sample(ONE,SUBJECT);
        assertTrue(store.find("",SUBJECT).isEmpty());
        var file=store.save(a);
        assertTrue(Files.isRegularFile(file),"stored analysis");
        assertEquals(a,store.read(file));
        var raw=Files.readString(file);
        for (String required:List.of("0x8000000000000000","0x0020000000000001","0xffffffffffffffff",
                "arch_undefined","missing_input","manual","schema_version")) {
            assertTrue(raw.contains(required),required);
        }
        assertThrows(IOException.class,()->store.save(a));
        var other=sample(TWO,new Binary("project","/other",SHA,"b".repeat(64),PC,X86,SHA,"ram",
            "gcc",List.of(),List.of()));
        store.save(other);
        assertEquals(List.of(a),store.find("ALPHA",SUBJECT));
        assertEquals(List.of(other),store.find("branch text",other.binary()));
        assertTrue(store.find("unknown",SUBJECT).isEmpty());
        assertEquals(2,store.find("",null).size());
        assertFalse(a.sameRun(other));
        assertTrue(a.sameRun(store.read(file)));
        assertThrows(IllegalArgumentException.class,()->store.save(sample("../escape",SUBJECT)));
        Files.writeString(file,raw.replace("0xffffffffffffffff","0xefffffffffffffff"));
        assertThrows(IOException.class,()->store.read(file));
        var result=store.search("",null);
        assertEquals(List.of(other),result.entries());
        assertEquals(1,result.warnings().size());
        LocalRecords.checkLength(64<<20);
        assertThrows(IOException.class,()->LocalRecords.checkLength((64<<20)+1));
        assertThrows(IOException.class,()->LocalRecords.verifyCopy(a,other));
        Files.writeString(file,raw.replaceFirst("\\{","{\"extra\":7,"));
        assertThrows(IOException.class,()->store.read(file));
        Files.writeString(file,raw);
        assertThrows(IOException.class,()->store.read(Files.createSymbolicLink(
            folder.resolve("link"),file)));
    }

    @Test public void exportsOnlySelectedSectionsAndPinsYaraBytes() throws Exception {
        var reports=new Reports();
        var recorded=sample(ONE,SUBJECT);
        var report=reports.markdown(recorded,Set.of(Section.TRACE,Section.GRAPH));
        assertTrue(report.contains("0x8000000000000000"),"lossless address");
        assertTrue(report.contains("arch_undefined"));
        assertTrue(report.contains("missing_input"));
        assertTrue(report.contains("mov.al"));
        assertTrue(report.contains("RAX (manual)"));
        assertTrue(report.contains("mermaid"));
        assertFalse(report.contains("branch text"));
        assertFalse(report.contains("#2 "), "the destination is not a confirmed step");
        assertTrue(report.contains("Next PC"));
        var partial=reports.markdown(recorded,Set.of(Section.INPUTS,Section.MEMORY,Section.FUNCTION));
        assertFalse(partial.contains("mermaid"));
        assertTrue(partial.contains("branch text"));
        assertTrue(reports.rule(recorded,1).contains("{ b0 01 }"));
        assertThrows(IllegalArgumentException.class,()->reports.rule(recorded,0));
        assertThrows(IllegalArgumentException.class,()->reports.rule(recorded,2));
        assertTrue(reports.compare(recorded,recorded).contains("Same trace"));
        var second=sample(TWO,new Binary("project","/other",SHA,"b".repeat(64),PC,X86,SHA,"ram",
            "gcc",List.of(),List.of()));
        assertTrue(reports.compare(recorded,second).contains("Different programs"));
        var left=new FunctionReport(1,"ram",128,"A | label","void foo()",List.of(),
            List.of(new FunctionReport.Edge(128,132,"fallthrough")),List.of("f"),List.of(),
            List.of("hello"),List.of(),"","Complete");
        var right=new FunctionReport(1,"ram",128,"B","int foo()",List.of(),List.of(),
            List.of("g"),List.of(),List.of("<img src=x>"),List.of(),"","Partial");
        var compared=reports.programs(new Reports.Comparison("one",left,"two",right));
        assertTrue(compared.contains("void foo()"));
        assertTrue(compared.contains("int foo()"));
        assertTrue(compared.contains("hello"));
        assertFalse(compared.contains("<img"));
        assertTrue(reports.batch(List.of(left,right)).contains("Partial"));
    }

    @Test public void aReplayNeedsIdenticalProvenanceAndOutcomes() {
        var a=sample(ONE,SUBJECT);
        var item=a.trace();
        var different=new Step(1,new Input(PC,List.of(0x90),List.of()),
            new Change(PC+2,"ghidra","nop",List.of(Cell.constant("ram@0000000070000000",32,7))));
        var changed=new Snapshot(8,1,3,"Paused",PC+2,List.of(different),item.notes());
        var differentEvidence=new Recording(TWO,"copy",2,BUILD,SUBJECT,TARGET,a.initial(),null,
            item,a.evidence(),a.contexts(),"different output",a.function());
        assertFalse(a.sameRun(differentEvidence),"recorded output must match");
        var otherRange=new Target(77,"reopened",61,X86,"ram",PC,PC+4);
        var changedScope=new Recording(TWO,"copy",2,BUILD,SUBJECT,otherRange,a.initial(),null,
            item,a.evidence(),a.contexts(),a.findings(),a.function());
        assertFalse(a.sameRun(changedScope),"selected scope must match");
        var differentStart=new Target(77,"reopened",61,X86,"ram",PC-1,PC+16);
        assertFalse(a.sameRun(new Recording(TWO,"copy",2,BUILD,SUBJECT,differentStart,a.initial(),null,
            item,a.evidence(),a.contexts(),a.findings(),a.function())));
        var wrong=copy(a,changed);
        assertTrue(new Reports().compare(a,wrong).contains("First different step #1"));
        assertTrue(new Reports().compare(a,wrong).contains("ram@"));
        assertEquals(a,copy(a,item));
        for (var snapshot:List.of(changed,new Snapshot(8,1,3,"Paused",PC+2,item.steps(),List.of()),
                new Snapshot(8,1,3,"Paused",PC+1,item.steps(),item.notes()),
                new Snapshot(8,1,3,"Stopped(Fault)",PC+2,item.steps(),item.notes()))) {
            assertFalse(a.sameRun(copy(a,snapshot)));
        }
        var linux=new ghidrarax.application.process.GuestOptions("0 /app","","","",9);
        for (var altered:List.of(
            new Recording(ONE,"copy",2,BUILD,SUBJECT,TARGET,null,linux,item,a.evidence(),a.contexts(),a.findings(),null),
            new Recording(ONE,"copy",2,BUILD,SUBJECT,TARGET,a.initial(),linux,item,a.evidence(),a.contexts(),a.findings(),null),
            new Recording(ONE,"copy",2,BUILD,SUBJECT,TARGET,a.initial(),null,item,List.of(),a.contexts(),a.findings(),null),
            new Recording(ONE,"copy",2,BUILD,SUBJECT,TARGET,a.initial(),null,item,a.evidence(),List.of(),a.findings(),null),
            new Recording(ONE,"copy",2,new Build("a","b","c","d",1,1,"r",SHA),SUBJECT,TARGET,a.initial(),
                null,item,a.evidence(),a.contexts(),a.findings(),null))) {
            assertFalse(a.sameRun(altered));
        }
        assertThrows(IllegalArgumentException.class,()->copy(a,new Snapshot(8,1,3,"Paused",PC,
            item.steps(),item.notes())).validate());
        assertThrows(IllegalArgumentException.class,()->copy(a,new Snapshot(8,0,3,"Paused",PC,List.of())).validate());
    }

    private static Recording copy(Recording data,Snapshot trace) {
        return new Recording(data.id(),data.label(),data.created(),data.build(),data.binary(),
            data.target(),data.initial(),data.linux(),trace,data.evidence(),data.contexts(),data.findings(),data.function());
    }

    @Test public void noMissingInstructionOrProofSurvivesDecode() {
        var good=sample(ONE,SUBJECT);
        var base=good.trace();
        var first=base.steps().getFirst();
        var witness=good.evidence().getFirst();
        var note=base.notes().getFirst();
        for (var proof:List.of(new Proof(2,0,0,true,1,1,List.of(),List.of()),
            new Proof(1,0,1,true,1,1,List.of(),List.of()),new Proof(1,0,0,true,0,1,List.of(),List.of()),
            new Proof(1,0,0,true,1,2,List.of(),List.of()),new Proof(1,1,1,true,1,1,List.of(),List.of()))) {
            var wrong=new Recording(ONE,"lost",1,BUILD,SUBJECT,TARGET,good.initial(),null,
                base,List.of(proof),good.contexts(),"",null);
            assertThrows(IllegalArgumentException.class,wrong::validate);
        }
        var later=new Step(2,first.input(),first.change());
        var second=new Note(2,null,null,null,List.of(),0,List.of());
        for (var trace:List.of(new Snapshot(1,2,1,"Paused",PC+2,List.of(first),List.of(note)),
            new Snapshot(1,1,1,"Paused",PC+2,List.of(first),List.of()),
            new Snapshot(1,1,1,"Paused",PC+2,List.of(first),List.of(second)),
            new Snapshot(1,1,1,"Paused",PC+2,List.of(later),List.of(note)))) {
            assertThrows(IllegalArgumentException.class,()->copy(good,trace).validate());
        }
        for (var code:List.of(List.<Integer>of(),List.of(300))) {
            var invalid=new Step(1,new Input(PC,code,List.of()),first.change());
            var trace=new Snapshot(1,1,1,"Paused",PC+2,List.of(invalid),List.of(note));
            assertThrows(IllegalArgumentException.class,()->copy(good,trace).validate());
        }
        var broken=new Snapshot(1,2,1,"Paused",PC+2,List.of(first,later),List.of(note,second));
        var other=new Build("1","a","b","c",1,2,"test","version");
        var settings=new ghidrarax.application.process.GuestOptions("0 /app","","","",1);
        for (var value:List.of(
            new Recording(ONE,"mark",1,other,SUBJECT,TARGET,good.initial(),null,base,good.evidence(),good.contexts(),"",null),
            new Recording(ONE,"mark",1,BUILD,SUBJECT,TARGET,good.initial(),settings,base,good.evidence(),good.contexts(),"",null),
            new Recording(ONE,"mark",1,BUILD,SUBJECT,TARGET,good.initial(),null,base,List.of(),good.contexts(),"",null),
            new Recording(ONE,"mark",1,BUILD,SUBJECT,TARGET,good.initial(),null,base,good.evidence(),List.of(),"",null),
            new Recording(ONE,"mark",1,BUILD,SUBJECT,TARGET,good.initial(),null,broken,List.of(witness,
                new Proof(2,0,0,true,1,1,List.of(),List.of())),List.of("start","start"),"",null))) {
            assertThrows(IllegalArgumentException.class,value::validate);
        }
        var report=new Recording(ONE,"sim",1,BUILD,SUBJECT,TARGET,null,settings,base,good.evidence(),
            good.contexts(),"io",new FunctionReport(1,"ram",PC,"name","proto",List.of(),List.of(),List.of(),
            List.of(),List.of(),List.of(),"","Partial"));
        var ui=new Reports();
        assertTrue(ui.markdown(report,Set.of(Section.INPUTS,Section.GRAPH)).contains("Next PC"));
        assertTrue(ui.compare(report,good).contains("Same program"));
    }

    @Test public void migrateTheDraftWithoutModifyingItsSource() throws Exception {
        var store=new LocalRecords(folder);
        var original=sample(ONE,SUBJECT);
        var text=store.encode(original);
        String draft="{\"schema_version\":0,\"analysis\":"+text+"}";
        var file=folder.resolve("old.rax");
        Files.writeString(file,draft);
        var current=store.migrate(file);
        assertNotEquals(file,current);
        assertEquals(draft,Files.readString(file));
        assertEquals(original,store.read(current));
        assertThrows(IOException.class,()->store.migrate(current));
        assertThrows(IOException.class,()->store.read(file));
        for (var broken:List.of("{",draft.replace(":0,",":17,"),
                draft.replace("arch_undefined","missing"),draft.replace("0x8000000000000000","0x7"),
                draft.replace("\"unknown\":[{","\"other\":[{"),draft.replace("\"verified\"","false")+"!!",
                draft.replaceFirst("\\{","{\"extra\":7,"),
                draft.replace("\"analysis\":{","\"analysis\":{\"extra\":7,"),
                "{\"schema_version\":0}")) {
            Files.writeString(file,broken);
            assertThrows(IOException.class,()->store.migrate(file),broken);
            assertEquals(broken,Files.readString(file));
            assertEquals(original,store.read(current));
        }
    }
}
