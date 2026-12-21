import ghidra.app.context.ListingActionContext;
import ghidra.app.services.CodeViewerService;
import ghidra.app.services.ProgramManager;
import ghidra.base.project.GhidraProject;
import ghidra.framework.main.FrontEndTool;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.ProgramSelection;
import ghidra.util.task.TaskMonitor;
import java.awt.Container;
import java.awt.Window;
import java.util.HexFormat;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JTable;
import javax.swing.JTextArea;

/** Use the stock CodeBrowser, including its real ProgramManager, Listing and marker service. */
public final class HostSmokeBrowser {
    private static void dismiss(Container parent) {
        for (var child:parent.getComponents()) {
            if (child instanceof JButton button && "No".equals(button.getText())) {
                button.doClick(0);
                return;
            }
            if (child instanceof Container nested) {
                dismiss(nested);
            }
        }
    }

    private static void configure(PluginTool tool,String plugin) throws Exception {
        // This new, disposable profile has no previous extension configuration.
        for (var window:Window.getWindows()) {
            if (window instanceof JDialog dialog && dialog.isShowing()
                    && "New Plugins Found!".equals(dialog.getTitle())) {
                dismiss(dialog);
            }
        }
        tool.addPlugin(plugin);
        tool.setSize(1440,900);
        tool.setLocation(0,0);
    }

    static void check(String plugin) throws Exception {
        var owner=HostSmokeBrowser.class;
        var project=GhidraProject.createProject(System.getProperty("user.home"),"ExampleProject",true);
        var language=DefaultLanguageService.getLanguageService().getLanguage(
            new LanguageID("x86:LE:64:default"));
        var program=new ProgramDB("Example",language,language.getDefaultCompilerSpec(),owner);
        var base=language.getDefaultSpace().getAddress(0x402000);
        var body=new AddressSet(base,base.add(8));
        int tx=program.startTransaction("Synthetic function");
        try {
            program.getMemory().createInitializedBlock(".text",base,64,(byte)0,TaskMonitor.DUMMY,false);
            program.getMemory().setBytes(base,HexFormat.of().parseHex("31c083c02083f864c3"));
            if (!new ghidra.app.cmd.disassemble.DisassembleCommand(base,body,true)
                    .applyTo(program,TaskMonitor.DUMMY)) {
                throw new AssertionError("CodeBrowser disassembly failed");
            }
            program.getFunctionManager().createFunction("compare_word",base,body,
                ghidra.program.model.symbol.SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(tx,true);
        }
        var front=HostSmoke.edt(()->new FrontEndTool(project.getProjectManager()) {
            @Override protected void shutdown() {
                // Only the test runner can decide the exit code after all assertions have run.
            }
        });
        var tool=HostSmoke.edt(()->{
            front.setActiveProject(project.getProject());
            var services=project.getProject().getToolServices();
            var browser=services.getToolChest().getToolTemplate("CodeBrowser").createTool(project.getProject());
            browser.setVisible(true);
            return browser;
        });
        try {
            var panel=HostSmoke.edt(()->{
                configure(tool,plugin);
                tool.getService(ProgramManager.class).openProgram(program);
                return tool.getComponentProvider("GhidraRAX").getComponent();
            });
            var viewer=tool.getService(CodeViewerService.class);
            HostSmoke.edt(()->{
                var listing=viewer.getListingPanel();
                listing.goTo(base);
                listing.setSelection(new ProgramSelection(base,base.add(7)),docking.widgets.EventTrigger.GUI_ACTION);
                var context=new ListingActionContext(null,null,program,viewer.getCurrentLocation(),
                    viewer.getCurrentSelection(),null);
                var action=tool.getAllActions().stream().filter(a->a.getName().equals("Emulate Selection"))
                    .findFirst().orElseThrow();
                if (!action.isEnabledForContext(context)) {
                    throw new AssertionError("CodeBrowser selection disabled");
                }
                action.actionPerformed(context);
                return true;
            });
            HostSmoke.await(panel,"status","Ready");
            HostSmoke.click(panel,"run");
            HostSmoke.await(panel,"next","0000000000402008");
            long visibleBy=System.nanoTime()+6_000_000_000L;
            while (System.nanoTime()<visibleBy && HostSmoke.edt(()->{
                var detail=(JTextArea)HostSmoke.find(panel,"detail");
                return !detail.isShowing() || detail.getVisibleRect().isEmpty();
            })) {
                Thread.sleep(20);
            }
            HostSmoke.edt(()->{
                var detail=(JTextArea)HostSmoke.find(panel,"detail");
                var rows=(JTable)HostSmoke.find(panel,"steps");
                if (!detail.getText().contains("compute_all_sub   rust_port")
                        || !detail.getText().contains("AF   0x1")
                        || rows.getRowCount()!=3 || rows.getVisibleRect().getHeight()<rows.getRowHeight()
                        || detail.getVisibleRect().getHeight()<detail.getFontMetrics(detail.getFont()).getHeight()*2) {
                    throw new AssertionError("CodeBrowser history or x86 evidence missing " +
                        rows.getVisibleRect()+" "+detail.getVisibleRect()+" "+detail.getText());
                }
                return true;
            });
            HostSmoke.click(panel,"listing");
            long until=System.nanoTime()+5_000_000_000L;
            while (System.nanoTime()<until) {
                if (HostSmoke.edt(()->base.add(5).equals(viewer.getCurrentLocation().getAddress()))) {
                    System.out.println("RAX_CODEBROWSER_OK 00402005");
                    return;
                }
                Thread.sleep(20);
            }
            throw new AssertionError("CodeBrowser did not navigate to the selected CMP");
        } finally {
            HostSmoke.edt(()->{
                tool.getService(ProgramManager.class).closeProgram(program,true);
                tool.setConfigChanged(false);
                tool.close();
                front.dispose();
                return true;
            });
            program.release(owner);
            project.close();
        }
    }
}
