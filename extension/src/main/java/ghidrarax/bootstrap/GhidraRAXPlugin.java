package ghidrarax.bootstrap;

import docking.WindowPosition;
import docking.action.MenuData;
import ghidra.app.CorePluginPackage;
import ghidra.app.context.ListingActionContext;
import ghidra.app.context.ListingContextAction;
import ghidra.app.context.ProgramLocationActionContext;
import ghidra.app.context.ProgramLocationContextAction;
import ghidra.util.task.TaskMonitorAdapter;
import ghidrarax.presentation.analysis.FunctionPanel;
import ghidrarax.infrastructure.analysis.FunctionReader;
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
import java.net.URISyntaxException;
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
    private final ProgramLocationContextAction analyze;
    private TaskMonitorAdapter query = new TaskMonitorAdapter(true);
    private final ComponentProviderAdapter provider;
    private final ListingContextAction selection;
    private volatile Binding active;
    private long generation;

    public GhidraRAXPlugin(PluginTool tool) {
        super(tool);
        tabs.addTab("Execution",panel);
        tabs.addTab("Function",function);
        provider = new ComponentProviderAdapter(tool,"GhidraRAX",getName()) {
            {
                setDefaultWindowPosition(WindowPosition.BOTTOM);
            }
            @Override public JComponent getComponent() { return tabs; }
        };
        provider.addToTool();
        selection = new ListingContextAction("Emulate Selection",getName()) {
            @Override protected boolean isEnabledForContext(ListingActionContext context) {
                return context.getSelection().getNumAddressRanges() == 1;
            }
            @Override protected void actionPerformed(ListingActionContext context) {
                open(context);
            }
        };
        selection.setPopupMenuData(new MenuData(new String[]{"GhidraRAX","Emulate Selection"}));
        tool.addAction(selection);
        analyze=new ProgramLocationContextAction("Analyze Function",getName()) {
            @Override protected void actionPerformed(ProgramLocationActionContext context) {
                inspectFunction(context);
            }
        };
        analyze.setPopupMenuData(new MenuData(new String[]{"GhidraRAX","Analyze Function"}));
        tool.addAction(analyze);
    }

    private void inspectFunction(ProgramLocationActionContext context) {
        query.cancel();
        function.begin();
        provider.setVisible(true);
        tabs.setSelectedComponent(function);
        var program=context.getProgram();
        var address=context.getAddress();
        var monitor=new TaskMonitorAdapter(true);
        query=monitor;
        tasks.execute(()->{
            var data=new FunctionReader().inspect(program,address,monitor);
            SwingUtilities.invokeLater(()->function.present(data,
                program.getModificationNumber(),monitor.isCancelled()));
        });
    }

    private void open(ListingActionContext context) {
        detach();
        tabs.setSelectedComponent(panel);
        provider.setVisible(true);
        var program = context.getProgram();
        var range = context.getSelection();
        try {
            if (range.getMaxAddress().next()==null) {
                throw new IllegalArgumentException("Selection crosses the address space boundary");
            }
            Target target = new Target(++generation, UUID.randomUUID().toString(),
                program.getModificationNumber(),program.getLanguageID().toString(),
                range.getMinAddress().getAddressSpace().getName(), range.getMinAddress().getOffset(),
                range.getMaxAddress().next().getOffset());
            Binding binding = new Binding(program,target);
            active = binding;
            tasks.execute(() -> binding.execute("open",List.of()));
        } catch (IllegalArgumentException failure) {
            panel.status(failure.getMessage());
        }
    }

    private void dispatch(String command) {
        Binding binding = active;
        if (binding == null) {
            panel.clear();
        } else if (command.equals("listing")) {
            binding.navigate(panel.selected(binding.target));
        } else if (command.equals("apply")) {
            try {
                var seeds=Inputs.parse(binding.target.language(),panel.inputs());
                tasks.execute(() -> binding.execute("apply",seeds));
            } catch (IllegalArgumentException invalid) {
                panel.status(invalid.getMessage());
            }
        } else if (command.equals("cancel")) {
            binding.guard.cancel();
        } else {
            tasks.execute(() -> binding.execute(command,List.of()));
        }
    }

    private void detach() {
        query.cancel();
        function.clear();
        Binding old = active;
        active = null;
        if (old != null) {
            old.guard.cancel();
            tasks.execute(old::close);
        }
        panel.clear();
    }

    @Override protected void programDeactivated(Program program) { detach(); }

    @Override public void dispose() {
        detach();
        tasks.shutdown();
        tool.removeAction(analyze);
        tool.removeAction(selection);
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

        Binding(Program program,Target target) {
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

        void start() throws URISyntaxException, IOException {
            Path jar = Path.of(GhidraRAXPlugin.class.getProtectionDomain().getCodeSource()
                .getLocation().toURI());
            Path home = jar.getParent().getParent();
            worker = new WorkerClient(home.resolve("os/linux_x86_64/rax-worker"),
                Files.readString(home.resolve("data/build-info.json")),this::navigate,
                backend -> update(() -> panel.status("Inspector " + backend)));
            last = worker.open(target);
            session = new Session(target,worker,new PcodeGuest(program,target,java.util.List.of()));
        }

        void execute(String command, List<Cell> seeds) {
            try {
                if (!current()) {
                    update(() -> panel.status("Program changed. Select the range again."));
                    return;
                }
                if (command.equals("open")) {
                    start();
                } else if (command.equals("apply")) {
                    last = worker.request("reset");
                    worker.inputs(seeds);
                    session = new Session(target,worker,new PcodeGuest(program,target,seeds));
                } else if (command.equals("inspect")) {
                    worker.inspect();
                    return;
                } else {
                    guard.start();
                    try {
                        last = session.execute(command,100_000,() -> guard.stopped(current()));
                    } finally {
                        guard.finish();
                    }
                }
                Snapshot snapshot = last;
                update(() -> {
                    panel.showRun(snapshot);
                    function.overlay(target.revision(),target.space(),snapshot.steps());
                });
            } catch (IOException | URISyntaxException | RuntimeException error) {
                update(() -> panel.status("Stopped · " + error.getMessage()));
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
            if (worker != null) {
                worker.close();
            }
        }
    }
}
