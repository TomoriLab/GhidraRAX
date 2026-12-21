import docking.action.DockingActionIf;
import ghidra.GhidraApplicationLayout;
import ghidra.app.context.ListingActionContext;
import ghidra.app.events.ProgramActivatedPluginEvent;
import ghidra.app.services.GoToService;
import ghidra.framework.Application;
import ghidra.framework.GhidraApplicationConfiguration;
import ghidra.framework.plugintool.Plugin;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;
import ghidra.util.SecureZipExtractor;
import ghidra.util.task.TaskMonitor;
import java.awt.Component;
import java.awt.Container;
import java.io.File;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.FutureTask;
import java.util.concurrent.Callable;
import javax.swing.AbstractButton;
import javax.swing.JLabel;
import javax.swing.SwingUtilities;

/** Install a local verification build in a fresh Ghidra profile and drive its actual actions. */
public final class HostSmoke {
    private static final class Tool extends PluginTool {
        private volatile Address address;
        private final ghidra.app.plugin.core.marker.MarkerManager markers=
            new ghidra.app.plugin.core.marker.MarkerManager("Marker fixture",this);
        private ghidra.program.model.listing.Program[] documents={};

        Tool() {
            super(null,null,null,"CodeBrowser",true,true,false);
        }

        @Override public <T> T getService(Class<T> type) {
            if (type == ghidra.app.services.ProgramManager.class) {
                return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},
                    (proxy,method,args)->{
                        if (method.getName().equals("getAllOpenPrograms")) {
                            return documents;
                        }
                        throw new AssertionError(method);
                    }));
            }
            if (type==ghidra.app.services.MarkerService.class) {
                return type.cast(markers);
            }
            if (type == GoToService.class) {
                return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},
                    (proxy,method,args) -> {
                        if (method.getName().equals("goTo")) {
                            address = (Address) args[0];
                            return true;
                        }
                        throw new AssertionError(method);
                    }));
            }
            return super.getService(type);
        }

        void cleanup() { markers.dispose(); dispose(); }
    }

    static <T> T edt(Callable<T> code) throws Exception {
        FutureTask<T> task = new FutureTask<>(code);
        SwingUtilities.invokeAndWait(task);
        return task.get();
    }

    static Component find(Container parent, String name) {
        for (Component child : parent.getComponents()) {
            if (name.equals(child.getName())) {
                return child;
            }
            if (child instanceof Container nested) {
                Component found = find(nested,name);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }

    static void click(Container panel, String action) throws Exception {
        edt(() -> {
            ((AbstractButton) find(panel,action)).doClick(0);
            return true;
        });
    }

    static void await(Container panel,String name,String expected) throws Exception {
        long until = System.nanoTime() + 20_000_000_000L;
        String value;
        do {
            value = edt(() -> ((JLabel) find(panel,name)).getText());
            if (value.contains(expected)) {
                return;
            }
            Thread.sleep(20);
        } while (System.nanoTime()<until);
        throw new AssertionError("Expected " + expected + " in " + value + " status " +
            edt(() -> ((JLabel)find(panel,"status")).getText()));
    }

    private static void action(Tool tool,ProgramDB program,Address address,String name) throws Exception {
        edt(()->{
            var item=tool.getAllActions().stream().filter(candidate->candidate.getName().equals(name))
                .findFirst().orElseThrow(()->new AssertionError("Missing host action "+name));
            item.actionPerformed(new ListingActionContext(null,null,program,
                new ProgramLocation(program,address),new ProgramSelection(address,address.add(11)),null));
            return true;
        });
    }

    private static String edit(Container panel,String name,String text) throws Exception {
        return edt(()->{
            var editor=(javax.swing.text.JTextComponent)find(panel,name);
            String previous=editor.getText();
            editor.setText(text);
            return previous;
        });
    }

    private static void checkEdits(Tool tool,ProgramDB program,Address address) throws Exception {
        program.clearUndo();
        action(tool,program,address.add(36),"Review Function Changes");
        var panel=edt(()->tool.getComponentProvider("GhidraRAX").getComponent());
        await(panel,"reviewStatus","Select a function");
        action(tool,program,address,"Review Function Changes");
        await(panel,"reviewStatus","Review");
        var label=edit(panel,"proposalNAME","After");
        if (!label.equals("Demo")) {
            throw new AssertionError("Wrong baseline "+label);
        }
        edit(panel,"proposalRETURN_TYPE","int");
        edit(panel,"proposalCOMMENT","evidence checked");
        click(panel,"preview");
        await(panel,"reviewStatus","3 changes");
        click(panel,"approve");
        await(panel,"reviewStatus","Choose");
        if (program.canUndo()) {
            throw new AssertionError("Unselected proposal changed the Program");
        }
        click(panel,"preview");
        click(panel,"selectNAME");
        click(panel,"reject");
        await(panel,"reviewStatus","Rejected");
        if (program.canUndo()) {
            throw new AssertionError("Rejected review changed the Program");
        }
        click(panel,"preview");
        for (String name:List.of("NAME","RETURN_TYPE","COMMENT")) {
            click(panel,"select"+name);
            click(panel,"ack"+name);
        }
        click(panel,"approve");
        await(panel,"reviewStatus","APPLIED");
        var function=program.getFunctionManager().getFunctionAt(address);
        if (!function.getName().equals("After") || !function.getReturnType().getDisplayName().equals("int")
                || !"evidence checked".equals(function.getComment()) || program.getUndoStackDepth()!=1) {
            throw new AssertionError("Review did not commit one bundle");
        }
        await(panel,"functionTitle","After");
        program.undo();
        function=program.getFunctionManager().getFunctionAt(address);
        if (!"Demo".equals(function.getName()) || function.getComment()!=null || program.canUndo()) {
            throw new AssertionError("Undo did not restore the approved bundle");
        }
    }

    private static void checkRecords(Tool tool,ProgramDB program,Address address,Container panel) throws Exception {
        if (edt(()->find(panel,"saveTrace"))==null) {
            throw new AssertionError("Missing archive action");
        }
        var directory=Path.of(System.getProperty("user.home"),"my synthetic archive");
        edit(panel,"recordFolder",directory.toString());
        edt(()->{
            var find=(AbstractButton)find(panel,"findRecords");
            find.setActionCommand("invalid");
            find.doClick(0);
            find.setActionCommand("findRecords");
            return true;
        });
        await(panel,"recordStatus","Unknown record command");
        edit(panel,"recordLabel","cpu-demo");
        click(panel,"saveTrace");
        await(panel,"recordStatus","Saved cpu-demo");
        click(panel,"replayRecord");
        await(panel,"recordStatus","Replay matched");
        click(panel,"includeMEMORY");
        click(panel,"reportRecord");
        await(panel,"recordStatus","Markdown preview");
        click(panel,"exportRecord");
        await(panel,"recordStatus","Exported");
        click(panel,"ruleRecord");
        await(panel,"recordStatus","YARA preview");
        click(panel,"exportRecord");
        await(panel,"recordStatus","Exported");
        try (var files=Files.list(directory)) {
            var names=files.toList();
            for (var suffix:List.of(".md",".yar",".rax.json")) {
                var path=names.stream().filter(x->x.toString().endsWith(suffix)).findFirst().orElseThrow();
                if (Files.size(path)==0) {
                    throw new AssertionError("Empty export "+path);
                }
            }
        }
        try (var files=Files.list(directory)) {
            var source=files.filter(path->path.toString().endsWith(".rax.json")).findFirst().orElseThrow();
            var draft=directory.resolve("baseline.rax");
            var json=com.google.gson.JsonParser.parseString(Files.readString(source)).getAsJsonObject();
            json.remove("sha256");
            json.addProperty("schema_version",0);
            Files.writeString(draft,json.toString());
            edit(panel,"draftPath",draft.toString());
            edit(panel,"recordFolder",directory.resolve("converted").toString());
            click(panel,"migrateRecord");
            await(panel,"recordStatus","Converted a copy");
            if (!Files.readString(draft).equals(json.toString())) {
                throw new AssertionError("Migration changed its input");
            }
            edit(panel,"recordFolder",directory.toString());
        }
        edit(panel,"recordLabel","linux-demo");
        click(panel,"saveGuest");
        await(panel,"recordStatus","Saved linux-demo");
        click(panel,"replayRecord");
        await(panel,"recordStatus","Replay matched");
        click(panel,"currentOnly");
        click(panel,"findRecords");
        await(panel,"recordStatus","2 records");
        click(panel,"currentOnly");
        edt(()->{
            ((javax.swing.JComboBox<?>)find(panel,"leftRecord")).setSelectedIndex(0);
            ((javax.swing.JComboBox<?>)find(panel,"rightRecord")).setSelectedIndex(1);
            return true;
        });
        click(panel,"compareRecords");
        await(panel,"recordStatus","Compared");
        edit(panel,"recordSearch","cpu-demo");
        click(panel,"findRecords");
        await(panel,"recordStatus","1 records");
        click(panel,"replayRecord");
        await(panel,"recordStatus","Replay matched");
        var sibling=new ProgramDB("Second",program.getLanguage(),program.getLanguage().getDefaultCompilerSpec(),HostSmoke.class);
        try {
            int tx=sibling.startTransaction("second program");
            try {
                sibling.getMemory().createInitializedBlock("second",address,12,(byte)0,TaskMonitor.DUMMY,false);
                sibling.getMemory().setBytes(address,java.util.HexFormat.of().parseHex("1f2003d5c0035fd6"));
                var body=new ghidra.program.model.address.AddressSet(address,address.add(7));
                if (!new ghidra.app.cmd.disassemble.DisassembleCommand(address,body,true)
                        .applyTo(sibling,TaskMonitor.DUMMY)) {
                    throw new AssertionError("Second disassembly failed");
                }
                sibling.getFunctionManager().createFunction("Different",address,body,
                    ghidra.program.model.symbol.SourceType.USER_DEFINED);
            } finally {
                sibling.endTransaction(tx,true);
            }
            tool.documents=new ghidra.program.model.listing.Program[]{program,sibling};
            edt(()->{
                ((AbstractButton)find(panel,"findRecords")).doClick(0);
                ((AbstractButton)find(panel,"browsePrograms")).doClick(0);
                return true;
            });
            click(panel,"comparePrograms");
            await(panel,"recordStatus","two different");
            edit(panel,"leftAddress","401000");
            edit(panel,"rightAddress","0x401000");
            edt(()->{
                ((javax.swing.JComboBox<?>)find(panel,"rightProgram")).setSelectedIndex(1);
                return true;
            });
            click(panel,"comparePrograms");
            await(panel,"recordStatus","Compared programs");
            String compared=edt(()->((javax.swing.JTextArea)find(panel,"recordPreview")).getText());
            if (!compared.contains("Demo") || !compared.contains("Different")) {
                throw new AssertionError("Equal addresses collapsed "+compared);
            }
            edit(panel,"leftAddress","401000 401030");
            click(panel,"batchPrograms");
            await(panel,"recordStatus","2 addresses");
            String report=edt(()->((javax.swing.JTextArea)find(panel,"recordPreview")).getText());
            if (!report.contains("No function")) {
                throw new AssertionError("The empty function was dropped");
            }
        } finally {
            tool.documents=new ghidra.program.model.listing.Program[]{program};
            click(panel,"browsePrograms");
            sibling.release(HostSmoke.class);
        }
    }

    private static void checkProcesses(Tool tool,ProgramDB program,Address address,String backend) throws Exception {
        var panel=edt(()->tool.getComponentProvider("GhidraRAX").getComponent());
        click(panel,"saveTrace");
        await(panel,"recordStatus","Open a CPU session");
        click(panel,"saveGuest");
        await(panel,"recordStatus","Load a Linux process");
        click(panel,"guestRun");
        await(panel,"processState","Select Emulate");
        action(tool,program,address,"Emulate Linux Process");
        await(panel,"processState","guest.elf");
        click(panel,"guestRun");
        await(panel,"processState","Load");
        click(panel,"guestSwitch");
        edit(panel,"guestFiles","77 /app");
        click(panel,"guestLoad");
        await(panel,"processState","file index");
        for (int index:List.of(3,0)) {
            edt(()->{
                ((javax.swing.JTextArea)find(panel,"guestFiles")).setText(index+" /app");
                ((AbstractButton)find(panel,"guestLoad")).doClick(0);
                ((AbstractButton)find(panel,"guestClose")).doClick(0);
                return true;
            });
        }
        for (int index:List.of(4,5)) {
            edit(panel,"guestFiles",index+" /app");
            click(panel,"guestLoad");
            await(panel,"processState","Ready");
            click(panel,"guestRun");
            await(panel,"processState",index==4?"Unsupported":"303 steps");
            if (index==4 && !edt(()->((javax.swing.JTextArea)find(panel,"guestReport")).getText())
                    .contains("Stopped at")) {
                throw new AssertionError("Missing syscall fault evidence");
            }
            if (index==5) {
                tool.address=null;
                click(panel,"guestInspect");
                await(panel,"processState","Inspector "+backend);
                System.out.println("RAX_FIRST "+backend);
                System.out.flush();
                long until=System.nanoTime()+6_000_000_000L;
                while (tool.address==null && System.nanoTime()<until) {
                    Thread.sleep(20);
                }
                if (tool.address==null || tool.address.getOffset()!=0x400100) {
                    var state=edt(()->((JLabel)find(panel,"processState")).getText());
                    throw new AssertionError("Historical Linux step #1, expected 0x400100, observed "+
                        tool.address+" / "+state);
                }
                tool.address=null;
            }
            click(panel,"guestClose");
            await(panel,"processState","Closed");
        }
        edit(panel,"guestFiles","3 /bad");
        click(panel,"guestLoad");
        await(panel,"processState","Load failed");
        edit(panel,"guestFiles","0 /app");
        edit(panel,"guestInput","sample");
        click(panel,"guestLoad");
        await(panel,"processState","Ready");
        click(panel,"guestGoto");
        click(panel,"guestCancel");
        click(panel,"guestStep");
        await(panel,"processState","1 steps");
        click(panel,"guestRun");
        await(panel,"processState","Exited(7)");
        String info=edt(()->((javax.swing.JTextArea)find(panel,"guestReport")).getText());
        for (var part:List.of("RAX","write","0x400114","/app","48f6be79","exit","0x7")) {
            if (!info.contains(part)) {
                throw new AssertionError("Guest output missing "+part+" in "+info);
            }
        }
        click(panel,"guestGoto");
        if (edt(()->tool.address)==null || tool.address.getOffset()!=0x400114) {
            throw new AssertionError("System call did not navigate to guest code "+tool.address);
        }
        tool.address=null;
        click(panel,"guestInspect");
        await(panel,"processState","Inspector "+backend);
        System.out.println("RAX_PROCESS "+backend);
        System.out.flush();
        long timeout=System.nanoTime()+10_000_000_000L;
        while (tool.address==null && System.nanoTime()<timeout) {
            Thread.sleep(20);
        }
        if (tool.address==null || tool.address.getOffset()!=0x400120) {
            throw new AssertionError("Inspector missed the exit syscall "+tool.address);
        }
        tool.address=null;
        click(panel,"guestRun");
        await(panel,"processState","Stopped");
        click(panel,"guestClose");
        await(panel,"processState","Closed");
        for (int index=1;index<=4;index++) {
            edit(panel,"guestFiles",(index%3)+" /app");
            click(panel,"guestLoad");
            await(panel,"processState","Ready");
            click(panel,"guestRun");
            await(panel,"processState","Exited(7)");
            if (index==1) {
                click(panel,"guestGoto");
                await(panel,"processState","outside");
            }
            if (index==2) {
                click(panel,"guestGoto");
                await(panel,"processState","differ");
            }
        }
        click(panel,"guestLoad");
        await(panel,"processState","Four processes");
        edt(()->{
            ((javax.swing.JComboBox<?>)find(panel,"guestSessions")).setSelectedIndex(2);
            return true;
        });
        click(panel,"guestSwitch");
        await(panel,"processState","Exited(7)");
    }

    private static void checkPaths(Tool tool,ProgramDB program,Address address) throws Exception {
        action(tool,program,address,"Emulate Selection");
        var panel=edt(()->tool.getComponentProvider("GhidraRAX").getComponent());
        await(panel,"status","Ready");
        if (edt(()->find(panel,"explore"))==null) {
            throw new AssertionError("Missing path comparison");
        }
        edit(panel,"symbol","X0");
        edit(panel,"first","bad");
        click(panel,"explore");
        await(panel,"pathState","Enter");
        edit(panel,"first","0");
        click(panel,"explore");
        await(panel,"pathState","confirmed prefix");
        edit(panel,"inputs","X0=0");
        click(panel,"apply");
        await(panel,"cpuStatus","Inputs applied");
        click(panel,"step");
        await(panel,"next","0000000000401048");
        click(panel,"explore");
        await(panel,"pathState","Compared");
        var proof=edt(()->((javax.swing.JTextArea)find(panel,"pathResult")).getText());
        if (!proof.contains("Verified") || !proof.contains("0x401044")) {
            throw new AssertionError("Incorrect path replay "+proof);
        }
        await(panel,"next","0000000000401048");
        click(panel,"closeCpu");
        await(panel,"cpuStatus","Closed");
    }

    private static void checkSessions(Tool tool,ProgramDB program,Address address) throws Exception {
        action(tool,program,address.add(48),"Emulate Function");
        var panel=edt(()->tool.getComponentProvider("GhidraRAX").getComponent());
        await(panel,"status","No function");
        click(panel,"switch");
        action(tool,program,address,"Emulate Function");
        await(panel,"cpuStatus","AAPCS64");
        edt(()->{
            ((javax.swing.JTextField)find(panel,"arguments")).setText("0x11 3");
            ((javax.swing.JTextArea)find(panel,"watches")).setText("x 0x401004 1 stop");
            ((javax.swing.JTextArea)find(panel,"mappings")).setText("0x5000 256 rw 5465737400");
            return true;
        });
        click(panel,"configure");
        await(panel,"cpuStatus","Inputs applied");
        click(panel,"arm");
        await(panel,"cpuStatus","Watches updated");
        click(panel,"run");
        await(panel,"next","0000000000401004");
        await(panel,"cpuStatus","Paused");
        click(panel,"checkpoint");
        await(panel,"cpuStatus","Saved #1");
        click(panel,"run");
        await(panel,"status","Stopped(Complete)");
        click(panel,"compare");
        await(panel,"cpuStatus","Compared #1");
        var changes=edt(()->((javax.swing.JTextArea)find(panel,"cpuDetail")).getText());
        if (!changes.contains("401004") || !changes.contains("401014")) {
            throw new AssertionError("Checkpoint diff missing PC "+changes);
        }
        click(panel,"restore");
        await(panel,"cpuStatus","Restored #1");
        await(panel,"next","0000000000401004");
        click(panel,"fork");
        await(panel,"cpuStatus","Forked");
        await(panel,"next","0000000000401004");
        edt(()->{
            ((javax.swing.JComboBox<?>)find(panel,"sessions")).setSelectedIndex(0);
            return true;
        });
        click(panel,"switch");
        await(panel,"cpuStatus","Selected");
        click(panel,"forget");
        await(panel,"cpuStatus","Removed #1");
        click(panel,"restore");
        await(panel,"cpuStatus","Select a checkpoint");
        click(panel,"closeCpu");
        await(panel,"cpuStatus","Closed");
        action(tool,program,address,"Emulate Basic Block");
        await(panel,"cpuStatus","Basic block");
        click(panel,"closeCpu");
        await(panel,"cpuStatus","Closed");
        action(tool,program,address,"Run Selection Once");
        await(panel,"cpuStatus","One-shot");
        action(tool,program,address.add(48),"Emulate Basic Block");
        await(panel,"status","No basic block");
    }

    private static void run(File host, Path source, String backend) throws Exception {
        GhidraApplicationLayout layout = new GhidraApplicationLayout(host);
        File extensions = new File(layout.getUserSettingsDir(),"Extensions");
        if (!extensions.toPath().startsWith(Path.of(System.getProperty("user.home")))) {
            throw new AssertionError("Smoke test requires a private profile");
        }
        Files.createDirectories(extensions.toPath());
        SecureZipExtractor.extractSecurely(source.toFile(),extensions,256,TaskMonitor.DUMMY);
        Path module = extensions.toPath().resolve("GhidraRAX");
        for (String binary : List.of("rax-worker","rax-ui")) {
            if (!Files.isExecutable(module.resolve("os/linux_x86_64").resolve(binary))) {
                throw new AssertionError("Not executable after extraction " + binary);
            }
        }
        var config=new GhidraApplicationConfiguration();
        config.setShowSplashScreen(false);
        Application.initializeApplication(ghidra.GhidraLauncher.initializeGhidraEnvironment(),config);
        var installed=ghidra.util.classfinder.ClassSearcher.getClasses(Plugin.class,
            candidate->candidate.getName().equals("ghidrarax.bootstrap.GhidraRAXPlugin"));
        if (installed.size()!=1 || !Files.isSameFile(module.resolve("lib/GhidraRAX.jar"),
                Path.of(installed.getFirst().getProtectionDomain().getCodeSource().getLocation().toURI()))) {
            throw new AssertionError("Ghidra ClassSearcher did not discover the installed plugin");
        }
        HostSmokeBrowser.check(installed.getFirst().getName());
        var language=DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("AARCH64:LE:64:v8A"));
        var program=new ProgramDB("Fixture",language,language.getDefaultCompilerSpec(),HostSmoke.class);
        Address address=program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401000);
        int tx = program.startTransaction("Create synthetic code");
        try {
            program.getMemory().createInitializedBlock(".text",address,0x100,(byte)0,TaskMonitor.DUMMY,false);
            program.getMemory().setBytes(address,java.util.HexFormat.of().parseHex("0000004a1f2003d50000004a1f2003d5c0035fd6"));
            var body=new ghidra.program.model.address.AddressSet(address,address.add(19));
            if (!new ghidra.app.cmd.disassemble.DisassembleCommand(address,body,true)
                .applyTo(program,TaskMonitor.DUMMY)) {
                throw new AssertionError("Synthetic function disassembly failed");
            }
            program.getMemory().setBytes(address.add(64),java.util.HexFormat.of().parseHex("40000034"));
            var sourceFile=Path.of(System.getProperty("rax.root"),"tests/fixtures/process/aarch64-hello.hex");
            var binary=java.util.HexFormat.of().parseHex(Files.readString(sourceFile).replace("\n",""));
            var code=address.getAddressSpace().getAddress(0x400000);
            program.getMemory().createInitializedBlock("guest",code,binary.length,(byte)0,TaskMonitor.DUMMY,false);
            program.getMemory().setBytes(code,binary);
            program.getMemory().createFileBytes("guest.elf",0,binary.length,new java.io.ByteArrayInputStream(binary),TaskMonitor.DUMMY);
            for (int i=1;i<=5;i++) {
                byte[] extra=binary.clone();
                if (i==1) {
                    extra[26]=0x45;
                    extra[82]=0x45;
                } else if (i==2) {
                    System.arraycopy(extra,256,extra,260,36);
                    System.arraycopy(java.util.HexFormat.of().parseHex("1f2003d5"),0,extra,256,4);
                    extra[96]+=4;
                    extra[104]+=4;
                } else if (i==3) {
                    extra[0]=0;
                } else if (i==4) {
                    System.arraycopy(java.util.HexFormat.of().parseHex("e8ff8fd2010000d4"),0,extra,256,8);
                } else {
                    extra=java.util.Arrays.copyOf(binary,256+303*4);
                    var bytes=java.nio.ByteBuffer.wrap(extra).order(java.nio.ByteOrder.LITTLE_ENDIAN);
                    bytes.putLong(96,extra.length);
                    bytes.putLong(104,extra.length);
                    for (int n=1;n<300;n++) {
                        bytes.putInt(256+n*4,0xd503201f);
                    }
                    System.arraycopy(binary,256+6*4,extra,256+300*4,12);
                }
                program.getMemory().createFileBytes("guest"+i+".elf",0,extra.length,
                    new java.io.ByteArrayInputStream(extra),TaskMonitor.DUMMY);
            }
            var demo=program.getFunctionManager().createFunction("Demo",address,body,
                ghidra.program.model.symbol.SourceType.USER_DEFINED);
            demo.setCallingConvention(program.getCompilerSpec().getDefaultCallingConvention().getName());
        } finally {
            program.endTransaction(tx,true);
        }
        var tool=edt(Tool::new);
        try {
            var type=installed.getFirst();
            Plugin plugin=edt(() -> {
                try {
                    Plugin instance=type.getConstructor(PluginTool.class).newInstance(tool);
                    tool.addPlugin(instance);
                    instance.processEvent(new ProgramActivatedPluginEvent("fixture",program));
                    return instance;
                } catch (ReflectiveOperationException | ghidra.framework.plugintool.util.PluginException e) {
                    throw new AssertionError(e);
                }
            });
            program.flushEvents();
            checkEdits(tool,program,address);
            program.flushEvents();
            long revision=program.getModificationNumber();
            checkProcesses(tool,program,address,backend);
            checkPaths(tool,program,address.add(64));
            checkSessions(tool,program,address);
            Container panel=edt(() -> {
                DockingActionIf action=tool.getAllActions().stream()
                    .filter(item -> item.getName().equals("Emulate Selection")).findFirst()
                    .orElseThrow(() -> new AssertionError("Missing selection action"));
                var range = new ProgramSelection(address,address.add(11));
                var location = new ProgramLocation(program,address);
                var context=new ListingActionContext(null,null,program,location,range,null);
                if (action.isEnabledForContext(new ListingActionContext(null,null,program,location,
                        new ProgramSelection(),null))) {
                    throw new AssertionError("Action enabled for empty selection");
                }
                if (!action.isEnabledForContext(context)) {
                    throw new AssertionError("Action disabled on valid selection");
                }
                Address last = address.getAddressSpace().getMaxAddress();
                var edge = new ListingActionContext(null,null,program,location,
                    new ProgramSelection(last,last),null);
                action.actionPerformed(edge);
                var provider = tool.getComponentProvider("GhidraRAX");
                var component = provider.getComponent();
                if (!((JLabel)find(component,"status")).getText().contains("boundary")) {
                    throw new AssertionError("End-of-space selection wrapped");
                }
                ((AbstractButton)find(component,"step")).doClick(0);
                for (var bad:List.of(new ProgramSelection(address.add(1),address.add(3)),
                        new ProgramSelection(address,address.add(5)))) {
                    action.actionPerformed(new ListingActionContext(null,null,program,location,bad,null));
                    if (!((JLabel)find(component,"status")).getText().contains("instruction boundary")) {
                        throw new AssertionError("Accepted a partial instruction selection");
                    }
                }
                action.actionPerformed(context);
                return component;
            });
            await(panel,"status","Ready");
            edt(() -> {
                var inputs=(javax.swing.JTextField)find(panel,"inputs");
                inputs.setText("X1=bad");
                inputs.postActionEvent();
                return true;
            });
            await(panel,"status","Expected register");
            edt(() -> {
                var inputs=(javax.swing.JTextField)find(panel,"inputs");
                inputs.setText("X1=0xffffffffffffffff");
                inputs.postActionEvent();
                return true;
            });
            await(panel,"status","Ready");
            click(panel,"cancel");
            click(panel,"step");
            await(panel,"next","0000000000401004");
            click(panel,"run");
            await(panel,"next","000000000040100C");
            String route=edt(()->((javax.swing.JTextArea)find(panel,"detail")).getText());
            if (!route.contains("rust_port") || !route.contains("fold_xor/fold_xx_to_i")) {
                throw new AssertionError("Missing native EOR " + route);
            }
            edt(() -> {
                var analyze=tool.getAllActions().stream().filter(item ->
                    item.getName().equals("Analyze Function")).findFirst()
                    .orElseThrow(()->new AssertionError("Missing function action"));
                analyze.actionPerformed(new ListingActionContext(null,null,program,
                    new ProgramLocation(program,address.add(4)),new ProgramSelection(),null));
                return true;
            });
            await(panel,"functionTitle","Demo");
            String overview=edt(()->((javax.swing.JTextArea)find(panel,"flowText")).getText());
            if (!overview.contains("observed ×1") || !overview.contains("candidate")) {
                throw new AssertionError("No observed edge in static graph "+overview);
            }
            if (edt(()->find(panel,"shortRuns"))==null) {
                throw new AssertionError("Missing bounded trials");
            }
            click(panel,"shortRuns");
            action(tool,program,address,"Analyze Function");
            await(panel,"trialState","Static");
            action(tool,program,address,"Analyze Function");
            await(panel,"trialState","Cached");
            click(panel,"shortRuns");
            click(panel,"autoAnalysis");
            edt(()->{
                for (int offset:new int[]{0,4,8,48}) {
                    plugin.processEvent(new ghidra.app.events.ProgramLocationPluginEvent("fixture",
                        new ProgramLocation(program,address.add(offset)),program));
                }
                return true;
            });
            await(panel,"trialState","Trials");
            String trials=edt(()->((javax.swing.JTextArea)find(panel,"trials")).getText());
            if (!trials.contains("inferred") && !trials.contains("timeout")) {
                throw new AssertionError("Trial omitted provenance "+trials);
            }
            click(panel,"autoAnalysis");
            edt(()->{
                var lookup=tool.getAllActions().stream().filter(item ->
                    item.getName().equals("Analyze Function")).findFirst().orElseThrow();
                for (var cursor:List.of(address.add(48),address,address.add(48))) {
                    lookup.actionPerformed(new ListingActionContext(null,null,program,
                        new ProgramLocation(program,cursor),new ProgramSelection(),null));
                }
                return true;
            });
            await(panel,"functionTitle","No function");
            await(panel,"trialState","partial");
            edt(()->{
                plugin.processEvent(new ghidra.app.events.ProgramLocationPluginEvent("fixture",
                    new ProgramLocation(program,address),program));
                return true;
            });
            click(panel,"listing");
            long waitUntil=System.nanoTime()+3_000_000_000L;
            while (tool.address==null && System.nanoTime()<waitUntil) {
                Thread.sleep(15);
            }
            if (!address.add(8).equals(edt(()->tool.address))) {
                throw new AssertionError("Explicit Listing navigation failed " + tool.address);
            }
            tool.address=null;
            edt(()->{
                var pc=tool.markers.getMarkerSet("GhidraRAX PC",program);
                var review=tool.markers.getMarkerSet("GhidraRAX review",program);
                if (pc==null || review==null || !address.add(12).equals(pc.getMinAddress())
                        || !address.add(8).equals(review.getMinAddress())) {
                    throw new AssertionError("Independent guest PC and review markers");
                }
                return true;
            });
            // A restored-events notification without a byte change must not move a live selection.
            program.setEventsEnabled(false);
            program.setEventsEnabled(true);
            program.flushEvents();
            if (edt(()->find(panel,"copyDiagnostics"))==null) {
                throw new AssertionError("Missing build diagnostics");
            }
            click(panel,"copy");
            var clipboard=java.awt.Toolkit.getDefaultToolkit().getSystemClipboard();
            String copied=(String)clipboard.getData(java.awt.datatransfer.DataFlavor.stringFlavor);
            if (!copied.contains("mask") || !copied.contains("0000000000401008")) {
                throw new AssertionError("Step copy lost evidence");
            }
            click(panel,"copyDiagnostics");
            String diagnostics=(String)clipboard.getData(java.awt.datatransfer.DataFlavor.stringFlavor);
            if (!diagnostics.contains("build_id") || !diagnostics.contains("schema_version")
                    || diagnostics.contains("Fixture") || diagnostics.contains("401008")) {
                throw new AssertionError("Diagnostics do not isolate build metadata");
            }
            checkRecords(tool,program,address,panel);
            click(panel,"reviewStep");
            await(panel,"reviewStatus","OBSERVED");
            click(panel,"reject");
            click(panel,"inspect");
            await(panel,"status","Inspector " + backend);
            System.out.println("RAX_FRAME " + backend);
            System.out.flush();
            long deadline=System.nanoTime()+15_000_000_000L;
            while (tool.address==null && System.nanoTime()<deadline) {
                Thread.sleep(30);
            }
            if (!address.add(8).equals(tool.address)) {
                throw new AssertionError("Listing did not receive selected step " + tool.address);
            }
            if (program.getModificationNumber()!=revision) {
                throw new AssertionError("Execution changed the Program");
            }
            // A completed run cannot be resumed. A subsequent external edit
            // invalidates even navigation to the still-visible Inspector row.
            click(panel,"step");
            await(panel,"status","Stopped ·");
            int edit = program.startTransaction("External edit");
            try {
                program.getListing().clearCodeUnits(address,address.add(3),false);
                program.getMemory().setByte(address,(byte)0x91);
            } finally {
                program.endTransaction(edit,true);
            }
            program.flushEvents();
            if (edt(()->tool.markers.getMarkerSet("GhidraRAX PC",program))!=null) {
                throw new AssertionError("Stale PC marker survived an edit");
            }
            click(panel,"replayRecord");
            await(panel,"recordStatus","Unverified");
            click(panel,"guestGoto");
            await(panel,"processState","no longer belongs");
            click(panel,"guestStep");
            await(panel,"processState","Program changed");
            click(panel,"step");
            await(panel,"status","Program changed");
            System.out.println("RAX_STALE " + backend);
            System.out.flush();
            await(panel,"status","Navigation blocked");
            edt(() -> {
                var action=tool.getAllActions().stream().filter(item ->
                    item.getName().equals("Emulate Selection")).findFirst().orElseThrow();
                var context=new ListingActionContext(null,null,program,new ProgramLocation(program,address),
                    new ProgramSelection(address,address.add(11)),null);
                for (int i=0;i<17;i++) {
                    action.actionPerformed(context);
                }
                if (!((JLabel)find(panel,"status")).getText().contains("Close a CPU session")) {
                    throw new AssertionError("Session limit was not enforced");
                }
                plugin.processEvent(new ProgramActivatedPluginEvent("fixture",null));
                plugin.processEvent(new ProgramActivatedPluginEvent("fixture",program));
                tool.removePlugins(List.of(plugin));
                return true;
            });
            long deadlineClose=System.nanoTime()+5_000_000_000L;
            while (ProcessHandle.current().descendants().anyMatch(ProcessHandle::isAlive)) {
                if (System.nanoTime()>deadlineClose) {
                    throw new AssertionError("Plugin leaked a child process");
                }
                Thread.sleep(25);
            }
            edt(() -> true);
            System.out.println("RAX_HOST_OK "+Application.getApplicationVersion()+" "+backend+" "+tool.address);
        } finally {
            edt(() -> { tool.cleanup(); return true; });
            program.release(HostSmoke.class);
        }
    }

    public static void main(String[] args) {
        try {
            run(new File(args[0]),Path.of(args[1]),args[2]);
            System.exit(0);
        } catch (Throwable error) {
            error.printStackTrace(System.err);
            System.exit(1);
        }
    }
}
