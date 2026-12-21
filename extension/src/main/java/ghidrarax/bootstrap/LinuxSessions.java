package ghidrarax.bootstrap;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidrarax.application.execution.Model.Location;
import ghidrarax.application.execution.Model.Target;
import ghidrarax.application.execution.RunGuard;
import ghidrarax.application.process.GuestOptions;
import ghidrarax.application.process.ProcessReport;
import ghidrarax.infrastructure.ipc.WorkerClient;
import ghidrarax.presentation.process.ProcessPanel;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.function.BiFunction;
import java.util.function.Supplier;
import javax.swing.SwingUtilities;

/** Each Linux process has an independent worker channel and can only see declared guest files. */
final class LinuxSessions {
    final ProcessPanel panel=new ProcessPanel(this::dispatch);
    private final Executor tasks;
    private final Supplier<String> instance;
    private final BiFunction<Program,Address,Boolean> navigate;
    private final LinkedHashMap<Long,Job> jobs=new LinkedHashMap<>();
    private volatile Job active;
    private Program source;
    private long generation;

    LinuxSessions(Executor tasks,Supplier<String> instance,BiFunction<Program,Address,Boolean> navigate) {
        this.tasks=tasks;
        this.instance=instance;
        this.navigate=navigate;
    }

    void show(Program program) {
        source=program;
        panel.sources(program.getMemory().getAllFileBytes().stream().map(file->
            file.getFilename()+"  ("+file.getSize()+" B)").toList());
    }

    private void close(Job job) {
        active=null;
        jobs.remove(job.target.session());
        job.guard.cancel();
        tasks.execute(job::close);
        panel.clear();
        panel.list(List.copyOf(jobs.keySet()),0);
    }

    ArchiveWorkspace.Live selected() {
        var job=java.util.Objects.requireNonNull(active,"Load a Linux process first");
        return new ArchiveWorkspace.Live(job.program,job.target,null,job.settings,job.worker,job.result.snapshot());
    }

    void detach() {
        for (var job:List.copyOf(jobs.values())) {
            close(job);
        }
        source=null;
        panel.clear();
    }

    private void dispatch(String command) {
        var job=active;
        if (source==null) {
            panel.status("Select Emulate Linux Process first.");
        } else if (command.equals("guestLoad")) {
            try {
                if (jobs.size()>=4) {
                    throw new IllegalArgumentException("Four processes are open. Close one first.");
                }
                var settings=panel.settings();
                var files=source.getMemory().getAllFileBytes();
                var entries=settings.tree(files.size());
                var target=new Target(++generation,instance.get(),source.getModificationNumber(),
                    source.getLanguageID().toString(),source.getLanguage().getDefaultSpace().getName(),0,-1L);
                var created=new Job(source,target,settings);
                active=created;
                jobs.put(target.session(),created);
                panel.list(List.copyOf(jobs.keySet()),target.session());
                panel.status("Loading…");
                tasks.execute(()->created.start(entries));
            } catch (IllegalArgumentException bad) {
                panel.status(bad.getMessage());
            }
        } else if (command.equals("guestSwitch")) {
            var chosen=jobs.get(panel.selected());
            if (chosen!=null) {
                active=chosen;
                panel.edit(chosen.settings);
                tasks.execute(()->chosen.perform("view"));
            }
        } else if (job==null) {
            panel.status("Load a process before running.");
        } else {
            switch (command) {
                case "guestClose" -> {
                    close(job);
                    panel.status("Closed process #"+job.target.session());
                }
                case "guestCancel" -> job.guard.cancel();
                case "guestGoto" -> {
                    var site=panel.site();
                    if (site!=null) {
                        var target=job.target;
                        job.jump(new Location(target.session(),1,site.sequence(),target.program(),
                            target.revision(),target.space(),site.pc()),job.result.snapshot());
                    }
                }
                default -> tasks.execute(()->job.perform(command));
            }
        }
    }

    private final class Job {
        private final Program program;
        private final Target target;
        private final GuestOptions settings;
        private final RunGuard guard;
        private WorkerClient worker;
        private volatile ProcessReport result;

        Job(Program program,Target target,GuestOptions settings) {
            this.program=program;
            this.target=target;
            this.settings=settings;
            guard=new RunGuard(target);
        }

        boolean current() {
            return guard.current(active==this,program.getModificationNumber());
        }

        void update(Runnable action) {
            SwingUtilities.invokeLater(()->{
                if (active==this) {
                    action.run();
                }
            });
        }

        void start(List<GuestOptions.Source> entries) {
            try {
                worker=GhidraRAXPlugin.connect(location->update(()->review(location)),
                    backend->update(()->panel.status("Inspector "+backend)));
                worker.open(target);
                worker.describe(program.getName()+" / Linux","");
                result=new ghidrarax.infrastructure.guest.GuestUpload().load(worker,program,settings,entries);
                perform("view");
            } catch (IOException | GeneralSecurityException | RuntimeException failed) {
                close();
                SwingUtilities.invokeLater(()->{
                    jobs.remove(target.session());
                    if (active==this) {
                        active=null;
                        panel.status("Load failed · "+failed.getMessage());
                    }
                    panel.list(List.copyOf(jobs.keySet()),panel.selectedId());
                });
            }
        }

        void perform(String command) {
            try {
                if (!current()) {
                    update(()->panel.status("Program changed. Reload the process."));
                    return;
                }
                if (command.equals("guestInspect")) {
                    worker.inspect();
                    return;
                }
                if (!command.equals("view")) {
                    guard.start();
                    long start=System.nanoTime();
                    int left=command.equals("guestStep")?1:10_000;
                    do {
                        int count=Math.min(256,left);
                        result=worker.advance(count);
                        left-=count;
                    } while (guard.resumeGuest(left,result.snapshot().state(),current(),System.nanoTime()-start));
                }
                var snapshot=result;
                update(()->panel.present(snapshot));
            } catch (IOException | RuntimeException failure) {
                update(()->panel.status("Stopped · "+failure.getMessage()));
            } finally {
                guard.finish();
            }
        }

        void review(Location location) {
            var client=worker;
            tasks.execute(()->{
                var page=client.reviewWindow(result.snapshot(),location);
                update(()->jump(location,page));
            });
        }

        void jump(Location location,ghidrarax.application.execution.Model.Snapshot snapshot) {
            if (!guard.permitsPage(current(),snapshot,result.snapshot(),location)) {
                panel.status("Guest step no longer belongs to this Program revision.");
                return;
            }
            var step=snapshot.steps().stream().filter(x->x.sequence()==location.sequence()).findFirst().orElseThrow();
            var at=program.getAddressFactory().getAddressSpace(target.space()).getAddress(location.pc());
            byte[] bytes=new byte[step.input().code().size()];
            try {
                if (GuestOptions.sameBytes(step.input().code(),bytes,program.getMemory().getBytes(at,bytes))) {
                    var client=worker;
                    boolean moved=navigate.apply(program,at);
                    String title=program.getName()+" / Linux";
                    tasks.execute(()->client.feedback(title,location.run(),location.pc(),moved));
                    return;
                }
            } catch (ghidra.program.model.mem.MemoryAccessException missing) {
                panel.status("Guest address is outside the Program.");
                return;
            }
            panel.status("Guest bytes differ from the Listing.");
        }

        void close() {
            if (worker!=null) {
                worker.close();
                worker=null;
            }
        }
    }
}
