package ghidrarax.bootstrap;

import docking.WindowPosition;
import ghidrarax.infrastructure.guest.Scope;
import ghidrarax.presentation.cpu.CpuPanel;
import ghidrarax.application.cpu.Checkpoints;
import ghidrarax.application.edit.Review;
import ghidrarax.infrastructure.edit.ProgramEditor;
import ghidrarax.presentation.edit.ChangePanel;
import ghidrarax.application.cpu.CpuImage;
import ghidrarax.application.cpu.Setup;
import ghidrarax.application.cpu.Watches;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.function.Consumer;
import java.util.function.Supplier;
import docking.action.MenuData;
import ghidra.app.CorePluginPackage;
import ghidra.app.context.ListingActionContext;
import ghidra.app.context.ListingContextAction;
import ghidra.app.context.ProgramLocationActionContext;
import ghidra.app.context.ProgramLocationContextAction;
import ghidra.util.task.TaskMonitorAdapter;
import ghidrarax.presentation.analysis.FunctionPanel;
import ghidrarax.infrastructure.analysis.FunctionReader;
import ghidrarax.infrastructure.analysis.TrialRunner;
import ghidrarax.infrastructure.analysis.PathRunner;
import ghidrarax.presentation.analysis.PathPanel;
import ghidrarax.application.analysis.AnalysisJobs;
import ghidra.program.util.ProgramLocation;
import ghidra.util.task.TimeoutTaskMonitor;
import java.util.concurrent.TimeUnit;
import javax.swing.JTabbedPane;
import ghidra.app.services.GoToService;
import ghidra.framework.plugintool.ComponentProviderAdapter;
import ghidra.program.model.listing.Program;
import ghidrarax.application.execution.Model.Location;
import ghidrarax.application.execution.Model.Snapshot;
import ghidrarax.application.execution.Model.Target;
import ghidrarax.application.execution.Session;
import ghidrarax.application.execution.Inputs;
import ghidrarax.application.execution.Model.Cell;
import java.util.List;
import ghidrarax.infrastructure.guest.PcodeGuest;
import ghidrarax.infrastructure.ipc.WorkerClient;
import ghidrarax.presentation.execution.RunPanel;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import ghidrarax.application.execution.RunGuard;
import javax.swing.JComponent;
import javax.swing.SwingUtilities;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;

@PluginInfo(status = PluginStatus.UNSTABLE, packageName = CorePluginPackage.NAME,
    category = PluginCategoryNames.ANALYSIS, shortDescription = "GhidraRAX",
    description = "Review execution of a selected instruction range and navigate its history.")
public final class GhidraRAXPlugin extends ProgramPlugin {
    private final RunPanel panel = new RunPanel(this::dispatch);
    private final ExecutorService tasks = Executors.newSingleThreadExecutor(
        Thread.ofVirtual().name("GhidraRAX host").factory());
    private final JTabbedPane tabs = new JTabbedPane();
    private final FunctionPanel function = new FunctionPanel();
    private final PathPanel paths=new PathPanel(this::dispatch);
    private final ChangePanel changes=new ChangePanel();
    private final CpuPanel cpu=new CpuPanel(this::dispatch);
    private final List<docking.action.DockingAction> actions=new ArrayList<>();
    private final LinkedHashMap<Long,Binding> sessions=new LinkedHashMap<>();
    private final Checkpoints checkpoints=new Checkpoints();
    private String instance=UUID.randomUUID().toString();
    private TaskMonitorAdapter query = new TaskMonitorAdapter(true);
    private final AnalysisJobs jobs=new AnalysisJobs();
    private AnalysisJobs.Key followed;
    private final ComponentProviderAdapter provider;
    private final LinuxSessions processes;
    private final ArchiveWorkspace archive;
    private volatile Binding active;
    private long generation;

    public GhidraRAXPlugin(PluginTool tool) {
        super(tool);
        processes=new LinuxSessions(tasks,()->instance,
            (program,address)->tool.getService(GoToService.class).goTo(address,program));
        archive=new ArchiveWorkspace(tasks,()->currentProgram,()->instance,
            ()->tool.getService(ghidra.app.services.ProgramManager.class).getAllOpenPrograms(),this::record);
        tabs.addTab("Execution",panel);
        tabs.addTab("Function",function);
        tabs.addTab("CPU",cpu);
        tabs.addTab("Changes",changes);
        tabs.addTab("Paths",paths);
        tabs.addTab("Linux",processes.panel);
        tabs.addTab("Records",archive.panel);
        provider = new ComponentProviderAdapter(tool,"GhidraRAX",getName()) {
            {
                setDefaultWindowPosition(WindowPosition.BOTTOM);
            }
            @Override public JComponent getComponent() { return tabs; }
        };
        provider.addToTool();
        selectionAction("Emulate Selection",false);
        selectionAction("Run Selection Once",true);
        locationAction("Analyze Function",this::inspectFunction);
        locationAction("Emulate Linux Process",context->{
            provider.setVisible(true);
            tabs.setSelectedComponent(processes.panel);
            processes.show(context.getProgram());
        });
        locationAction("Review Function Changes",context->review(
            context.getProgram(),context.getAddress(),null));
        locationAction("Emulate Function",context->launch(context,
            ()->Scope.function(context.getProgram(),context.getAddress())));
        locationAction("Emulate Basic Block",context->launch(context,
            ()->Scope.block(context.getProgram(),context.getAddress(),ghidra.util.task.TaskMonitor.DUMMY)));
    }

    private void locationAction(String label,Consumer<ProgramLocationActionContext> action) {
        var item=new ProgramLocationContextAction(label,getName()) {
            @Override protected void actionPerformed(ProgramLocationActionContext context) {
                action.accept(context);
            }
        };
        item.setPopupMenuData(new MenuData(new String[]{"GhidraRAX",label}));
        actions.add(item);
        tool.addAction(item);
    }

    private void selectionAction(String label,boolean once) {
        var item=new ListingContextAction(label,getName()) {
            @Override protected boolean isEnabledForContext(ListingActionContext context) {
                return context.getSelection().getNumAddressRanges()==1;
            }
            @Override protected void actionPerformed(ListingActionContext context) {
                launch(context,()->Scope.selection(context.getSelection(),once));
            }
        };
        item.setPopupMenuData(new MenuData(new String[]{"GhidraRAX",label}));
        actions.add(item);
        tool.addAction(item);
    }

    private void launch(ProgramLocationActionContext context,Supplier<Scope> factory) {
        provider.setVisible(true);
        tabs.setSelectedComponent(panel);
        try {
            open(context.getProgram(),factory.get(),null,new Setup("","","","",cpu.form().userMode()));
        } catch (IllegalArgumentException failure) {
            status(failure.getMessage());
        }
    }

    private void status(String message) {
        panel.status(message);
        cpu.status(message);
    }

    private void open(Program program,Scope scope,CpuImage fork,Setup form) {
        if (sessions.size()>=16) {
            status("Close a CPU session before opening another.");
            return;
        }
        Target target = new Target(++generation,instance,program.getModificationNumber(),
            program.getLanguageID().toString(),scope.start().getAddressSpace().getName(),
            scope.start().getOffset(),scope.end().getOffset());
        var binding=new Binding(program,target,scope,form);
        sessions.put(target.session(),binding);
        select(binding);
        tasks.execute(()->binding.execute("open",List.of(),form,0,fork));
    }

    private void select(Binding binding) {
        query.cancel();
        jobs.reset();
        followed=null;
        function.clear();
        panel.clear();
        active=binding;
        paths.select(binding.target.language());
        panel.setInputs(binding.registers);
        cpu.edit(binding.form);
        cpu.list(List.copyOf(sessions.keySet()),binding.target.session(),checkpoints.ids(binding.target));
        status("Loading…");
    }

    private void closeSession(Binding binding) {
        sessions.remove(binding.target.session());
        binding.guard.cancel();
        active=null;
        tasks.execute(binding::close);
        panel.clear();
        cpu.clear();
        paths.clear();
        cpu.list(List.copyOf(sessions.keySet()),0,List.of());
        status("Closed session #"+binding.target.session());
    }

    private void dispatch(String command) {
        var selected=active;
        if (command.equals("switch")) {
            var next=sessions.get(cpu.selectedSession());
            if (next!=null) {
                select(next);
                tasks.execute(()->next.execute("view",List.of(),next.form,0,null));
            }
        } else if (selected==null) {
            panel.clear();
        } else if (command.equals("closeCpu")) {
            closeSession(selected);
        } else if (command.equals("explore")) {
            try {
                long first=paths.first();
                int count=paths.count();
                String register=paths.register();
                paths.showReport("Comparing…","");
                tasks.execute(()->selected.explore(register,first,count));
            } catch (NumberFormatException invalid) {
                paths.showReport("Enter an unsigned decimal or hexadecimal value.","");
            }
        } else if (command.equals("reviewStep")) {
            var location=panel.selected(selected.target);
            var address=selected.program.getAddressFactory().getAddressSpace(location.space())
                .getAddress(location.pc());
            review(selected.program,address,()->Review.observed(selected.target,selected.last,
                location,selected.current()));
        } else if (command.equals("listing")) {
            selected.navigate(panel.selected(selected.target));
        } else if (command.equals("cancel")) {
            selected.guard.cancel();
        } else {
            String registers=panel.inputs();
            Setup form=cpu.form();
            long point=cpu.selectedPoint();
            try {
                boolean inputs=command.equals("apply") || command.equals("configure");
                var seeds=inputs?Inputs.parse(selected.target.language(),registers):List.<Cell>of();
                if (inputs) {
                    selected.registers=registers;
                }
                tasks.execute(()->selected.execute(command,seeds,form,point,null));
            } catch (IllegalArgumentException invalid) {
                status(invalid.getMessage());
            }
        }
    }

    private void review(Program program,ghidra.program.model.address.Address cursor,Supplier<Review.Source> source) {
        provider.setVisible(true);
        tabs.setSelectedComponent(changes);
        var editor=new ProgramEditor(program,cursor,()->instance,source);
        changes.open(editor::read,plan->editor.apply(plan,()->{
            invalidateRuns();
            analyze(program,cursor,false);
        }));
    }

    private void detach() {
        invalidateRuns();
        changes.clear("Program closed or changed.");
        instance=UUID.randomUUID().toString();
    }

    private void invalidateRuns() {
        query.cancel();
        jobs.reset();
        followed=null;
        function.clear();
        active=null;
        processes.detach();
        archive.clear();
        for (var binding:sessions.values()) {
            binding.guard.cancel();
            tasks.execute(binding::close);
        }
        sessions.clear();
        cpu.clear();
        paths.clear();
        panel.clear();
    }

    private ArchiveWorkspace.Live record(boolean linux) {
        if (linux) {
            return processes.selected();
        }
        var row=java.util.Objects.requireNonNull(active,"Open a CPU session first");
        return new ArchiveWorkspace.Live(row.program,row.target,row.guest.entry(),null,row.worker,row.last);
    }

    static Path home() {
        var source=GhidraRAXPlugin.class.getProtectionDomain().getCodeSource().getLocation();
        return Path.of(java.net.URI.create(source.toExternalForm())).getParent().getParent();
    }

    static WorkerClient connect(Consumer<? super Location> listing,Consumer<? super String> presented)
            throws IOException {
        var home=home();
        return new WorkerClient(home.resolve("os/linux_x86_64/rax-worker"),
            Files.readString(home.resolve("data/build-info.json")),listing::accept,presented::accept);
    }

    private void inspectFunction(ProgramLocationActionContext context) {
        provider.setVisible(true);
        tabs.setSelectedComponent(function);
        analyze(context.getProgram(),context.getAddress(),false);
    }

    @Override protected void locationChanged(ProgramLocation location) {
        if (location!=null && function.automatic()) {
            analyze(location.getProgram(),location.getAddress(),true);
        }
    }

    private void analyze(Program program,ghidra.program.model.address.Address address,boolean cursor) {
        var containing=program.getFunctionManager().getFunctionContaining(address);
        if (containing==null && cursor) {
            followed=null;
            return;
        }
        var entry=containing==null?address:containing.getEntryPoint();
        var key=new AnalysisJobs.Key(instance,program.getModificationNumber(),
            program.getLanguageID().toString(),program.getCompilerSpec().getCompilerSpecID().toString(),
            entry.getAddressSpace().getName(),entry.getOffset(),"functions-1",500,function.dynamic());
        if (cursor && key.equals(followed)) {
            return;
        }
        followed=key;
        jobs.begin(key).ifPresent(request->{
            query.cancel();
            function.begin();
            if (request.cached()!=null) {
                receive(program,request,request.cached());
                return;
            }
            var monitor=new TaskMonitorAdapter(true);
            query=monitor;
            tasks.execute(()->{
                var timing=TimeoutTaskMonitor.timeoutIn(key.millis(),TimeUnit.MILLISECONDS,monitor);
                try {
                    var data=new FunctionReader().inspect(program,entry,timing);
                    // Reject any unsolicited navigation or UI notification on a trial-only channel.
                    Consumer<Object> unsupported=List.of()::add;
                    var runner=new TrialRunner(()->connect(unsupported,unsupported));
                    var trials=AnalysisJobs.trials(key.dynamic(),timing::isCancelled,
                        input->runner.run(key.instance(),program,entry,input,timing));
                    var result=new AnalysisJobs.Result(data,trials.finish(timing.didTimeout()));
                    SwingUtilities.invokeLater(()->receive(program,request,result));
                } finally {
                    timing.finished();
                }
            });
        });
    }

    private void receive(Program program,AnalysisJobs.Request ticket,AnalysisJobs.Result result) {
        long revision=program.getModificationNumber();
        if (jobs.finish(ticket,revision,result)) {
            function.present(result.report(),revision,false);
            String origin=ticket.cached()!=null?"Cached":ticket.key().dynamic()?"Trials":"Static";
            function.trials(origin+(result.trials().complete()?" · complete":" · partial"),
                result.trials().text());
        }
    }

    @Override protected void programDeactivated(Program program) { detach(); }

    @Override public void dispose() {
        detach();
        tasks.shutdown();
        actions.forEach(tool::removeAction);
        provider.removeFromTool();
        super.dispose();
    }

    private final class Binding {
        final Program program;
        final Target target;
        final RunGuard guard;
        WorkerClient worker;
        Session session;
        volatile Snapshot last;

        private final Scope scope;
        private PcodeGuest guest;
        private Watches watches;
        private volatile Setup form;
        private String registers="";

        Binding(Program program,Target target,Scope scope,Setup form) {
            this.form=form;
            this.scope=scope;
            this.program = program;
            this.target = target;
            this.guard = new RunGuard(target);
        }

        boolean current() {
            return guard.current(active == this,program.getModificationNumber());
        }

        void update(Runnable action) {
            SwingUtilities.invokeLater(() -> {
                if (active == this) {
                    action.run();
                }
            });
        }

        void start() throws IOException {
            worker = connect(this::navigate,
                backend -> update(() -> panel.status("Inspector " + backend)));
            last = worker.open(target);
        }

        void configure(CpuImage image,Setup settings) throws IOException {
            var rules=settings.monitor(target.space());
            var next=new PcodeGuest(program,target,image);
            last=worker.prepare(image);
            guest=next;
            form=settings;
            watches=rules;
            session=new Session(target,worker,guest);
        }

        void advance(String command) throws IOException {
            guard.start();
            try {
                last=session.execute(command,100_000,()->guard.stopped(current()),watches);
            } finally {
                guard.finish();
            }
        }

        void explore(String register,long first,int count) {
            guard.start();
            try {
                Consumer<Object> unsupported=List.of()::add;
                var runner=new PathRunner(()->connect(unsupported,unsupported));
                long start=System.nanoTime();
                String result=runner.compare(program,target,guest.image(),worker,last,register,first,count,
                    () -> guard.stopped(current(),System.nanoTime()-start));
                update(()->paths.showReport("Compared "+register+" · sample only",result));
            } catch (IOException | RuntimeException error) {
                update(()->paths.showReport(error.getMessage(),""));
            } finally {
                guard.finish();
            }
        }

        void display(String message,String extra) {
            Snapshot snapshot=last;
            var image=guest.image();
            var events=watches.hits();
            update(()->{
                panel.showRun(snapshot);
                paths.clear();
                function.overlay(target.revision(),target.space(),snapshot.steps());
                cpu.list(List.copyOf(sessions.keySet()),target.session(),checkpoints.ids(target));
                cpu.show(message,image,events,extra);
            });
        }

        void execute(String command,List<Cell> seeds,Setup settings,long point,CpuImage fork) {
            try {
                if (!current()) {
                    update(()->status("Program changed. Select the range again."));
                    return;
                }
                String message;
                String extra="";
                switch (command) {
                    case "open" -> {
                        start();
                        configure(fork==null?form.build(target,seeds,scope.abi(),scope.calls()):fork,form);
                        message=fork==null?"Ready":"Forked session";
                        if (scope.once()) {
                            advance("run");
                            var snapshot=last;
                            update(()->{
                                closeSession(this);
                                panel.showRun(snapshot);
                                cpu.status("One-shot · "+snapshot.state());
                            });
                            return;
                        }
                    }
                    case "apply","configure" -> {
                        configure(settings.build(target,seeds,scope.abi(),scope.calls()),settings);
                        message="Inputs applied";
                    }
                    case "arm" -> {
                        watches=settings.monitor(target.space());
                        form=new Setup(form.arguments(),form.mappings(),form.stubs(),
                            settings.watches(),form.userMode());
                        message="Watches updated";
                    }
                    case "checkpoint" -> {
                        var saved=checkpoints.save(target,last.run(),last.confirmed(),guest.image());
                        message="Saved #"+saved.id();
                    }
                    case "restore" -> {
                        var saved=checkpoints.get(target,point);
                        configure(saved.image(),form);
                        message="Restored #"+point;
                    }
                    case "compare" -> {
                        extra=checkpoints.changes(checkpoints.get(target,point),guest.image());
                        message="Compared #"+point;
                    }
                    case "forget" -> {
                        checkpoints.forget(target,point);
                        message="Removed #"+point;
                    }
                    case "fork" -> {
                        var saved=checkpoints.get(target,point);
                        update(()->open(program,scope,saved.image(),form));
                        return;
                    }
                    case "view" -> message="Selected session #"+target.session();
                    case "inspect" -> {
                        worker.inspect();
                        return;
                    }
                    default -> {
                        advance(command);
                        message=last.state();
                    }
                }
                display(message+"   ·   "+scope.title(),extra+worker.memory());
            } catch (IOException | RuntimeException error) {
                update(()->status("Stopped · "+error.getMessage()));
            }
        }

        void navigate(Location location) {
            update(() -> {
                if (!guard.permits(current(),last,location)) {
                    panel.status("Stale execution. Navigation blocked.");
                    return;
                }
                var space = program.getAddressFactory().getAddressSpace(location.space());
                tool.getService(GoToService.class).goTo(space.getAddress(location.pc()),program);
            });
        }

        void close() {
            checkpoints.close(target);
            if (worker != null) {
                worker.close();
            }
        }
    }
}
