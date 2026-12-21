package ghidrarax.bootstrap;

import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import ghidrarax.application.cpu.CpuImage;
import ghidrarax.application.execution.Model.Snapshot;
import ghidrarax.application.execution.Model.Target;
import ghidrarax.application.process.GuestOptions;
import ghidrarax.application.records.Reports;
import ghidrarax.infrastructure.analysis.Queries;
import ghidrarax.infrastructure.ipc.WorkerClient;
import ghidrarax.infrastructure.records.Capture;
import ghidrarax.infrastructure.records.LocalRecords;
import ghidrarax.infrastructure.records.Replay;
import ghidrarax.presentation.records.RecordPanel;
import ghidrarax.presentation.records.RecordPanel.Form;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.Executor;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import javax.swing.SwingUtilities;

/** The archive is isolated from the editing commands. Replays receive a separate worker. */
final class ArchiveWorkspace {
    record Live(Program program,Target target,CpuImage initial,GuestOptions guest,WorkerClient worker,Snapshot tail) {}
    private record Document(String title,String text,boolean yara) {}
    private final Executor tasks;
    private final Supplier<Program> current;
    private final Supplier<String> identity;
    private final Supplier<Program[]> open;
    private final Function<Boolean,Live> selected;
    private final Reports reports=new Reports();
    private final Queries queries=new Queries();
    private List<Program> programs=List.of();
    private Document preview;
    private long serial;
    final RecordPanel panel=new RecordPanel(this::dispatch,
        Path.of(System.getProperty("user.home"),".local","share","GhidraRAX","records").toString());

    ArchiveWorkspace(Executor tasks,Supplier<Program> current,Supplier<String> identity,
            Supplier<Program[]> open,Function<Boolean,Live> selected) {
        this.tasks=tasks;
        this.current=current;
        this.identity=identity;
        this.open=open;
        this.selected=selected;
    }

    void clear() {
        serial++;
        programs=List.of();
        preview=null;
        panel.clear();
    }

    private void dispatch(String command) {
        long request=++serial;
        if ("browsePrograms".equals(command)) {
            programs=List.copyOf(Arrays.asList(open.get()));
            panel.programs(programs.stream().map(Program::getName).toList());
            return;
        }
        try {
            var form=panel.form();
            var store=new LocalRecords(Path.of(form.folder()));
            var program=current.get();
            var instance=identity.get();
            var available=programs;
            var document=preview;
            Live live=command.startsWith("save")?selected.apply(command.equals("saveGuest")):null;
            panel.status("Working…");
            tasks.execute(()->{
                try {
                    var result=process(command,form,store,program,instance,available,live,document);
                    update(request,result);
                } catch (IOException | GeneralSecurityException | RuntimeException failure) {
                    update(request,()->panel.status("Stopped · "+failure.getMessage()));
                }
            });
        } catch (RuntimeException invalid) {
            panel.status("Stopped · "+invalid.getMessage());
        }
    }

    private void update(long request,Runnable work) {
        SwingUtilities.invokeLater(()->{
            if (serial==request) {
                work.run();
            }
        });
    }

    private Runnable show(String title,String text,boolean rule) {
        return ()->{
            preview=new Document(title,text,rule);
            panel.show(title,text,true);
        };
    }

    private Runnable process(String command,Form form,LocalRecords store,Program program,String instance,
            List<Program> available,Live live,Document document) throws IOException,GeneralSecurityException {
        var capture=new Capture(store.build(GhidraRAXPlugin.home()));
        return switch (command) {
            case "saveTrace","saveGuest" -> {
                var value=capture.recording(form.label(),live.program(),live.target(),live.initial(),
                    live.guest(),live.worker(),live.tail());
                var destination=store.save(value);
                yield ()->{
                    panel.list(List.of(value));
                    panel.show("Saved "+value.label(),destination.toString(),false);
                };
            }
            case "findRecords" -> {
                var found=store.search(form.query(),form.scope()?Capture.identify(program,instance):null);
                yield ()->{
                    panel.list(found.entries());
                    panel.show(found.entries().size()+" records",String.join("\n",found.warnings()),false);
                };
            }
            case "migrateRecord" -> {
                var file=store.migrate(Path.of(form.draft()));
                yield ()->panel.show("Converted a copy",file.toString(),false);
            }
            case "reportRecord" -> show("Markdown preview",reports.markdown(
                    Objects.requireNonNull(form.left(),"Select record A"),form.sections()),false);
            case "ruleRecord" -> show("YARA preview",reports.rule(
                    Objects.requireNonNull(form.left(),"Select record A"),Long.parseLong(form.sequence())),true);
            case "exportRecord" -> {
                var path=store.export(document.text(),document.yara());
                yield ()->panel.status("Exported "+path);
            }
            case "compareRecords" -> show("Compared records",reports.compare(
                Objects.requireNonNull(form.left(),"Select record A"),
                Objects.requireNonNull(form.right(),"Select record B")),false);
            case "batchPrograms" -> {
                var ids=queries.addresses(form.address());
                var table=queries.markdown(available.get(form.first()),ids,TaskMonitor.DUMMY);
                yield show(ids.size()+" addresses",table,false);
            }
            case "comparePrograms" -> {
                var left=available.get(form.first());
                var right=available.get(form.second());
                if (left==right) {
                    throw new IllegalArgumentException("Select two different Programs");
                }
                var pair=new Reports.Comparison(left.getDomainFile().getPathname(),
                    queries.one(left,form.address(),TaskMonitor.DUMMY),right.getDomainFile().getPathname(),
                    queries.one(right,form.other(),TaskMonitor.DUMMY));
                yield show("Compared programs",reports.programs(pair),false);
            }
            case "replayRecord" -> {
                Consumer<Object> unsupported=List.of()::add;
                var replayer=new Replay(capture,()->GhidraRAXPlugin.connect(unsupported,unsupported));
                boolean matched=replayer.verify(program,instance,Objects.requireNonNull(form.left(),"Select a record first"));
                yield ()->panel.status(matched?"Replay matched":"Unverified · program, inputs or results differ");
            }
            default -> throw new IllegalArgumentException("Unknown record command");
        };
    }
}
