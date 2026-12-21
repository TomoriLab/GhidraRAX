package ghidrarax.presentation.analysis;

import ghidrarax.application.analysis.FunctionReport;
import ghidrarax.application.analysis.FunctionReport.Instruction;
import ghidrarax.application.execution.Model.Step;
import java.awt.BorderLayout;
import java.awt.Font;
import java.util.List;
import java.util.Locale;
import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JCheckBox;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;

/** Show a stable read-only report. Listing and p-code are independent of decompiler success. */
public final class FunctionPanel extends JPanel {
    private static final long serialVersionUID=1L;
    private final JLabel title=new JLabel();
    private final JCheckBox auto=new JCheckBox("Follow functions");
    private final JCheckBox emulate=new JCheckBox("Short runs",true);
    private final JTextArea trials=text("trials");
    private final JLabel trialState=new JLabel();
    private final JTabbedPane tabs=new JTabbedPane();
    private final JTextArea listing=text("assembly");
    private final JTextArea source=text("decompiled");
    private final JTextArea pcode=text("pcode");
    private final JTextArea refs=text("references");
    private final JTextArea symbols=text("symbols");
    private final JTextArea strings=text("strings");
    private final JTextArea locals=text("locals");
    private final JTextArea edges=text("flowText");
    private final FlowGraph graph=new FlowGraph();
    private transient FunctionReport report;
    private transient long traceRevision;
    private transient String traceSpace="";
    private transient List<Step> trace=List.of();

    public FunctionPanel() {
        super(new BorderLayout(0,8));
        setBorder(BorderFactory.createEmptyBorder(8,8,8,8));
        title.setName("functionTitle");
        var toolbar=new JPanel(new BorderLayout());
        var options=new JPanel();
        auto.setName("autoAnalysis");
        emulate.setName("shortRuns");
        trialState.setName("trialState");
        options.add(auto);
        options.add(emulate);
        toolbar.add(title,BorderLayout.CENTER);
        toolbar.add(options,BorderLayout.EAST);
        add(toolbar,BorderLayout.NORTH);
        add(trialState,BorderLayout.SOUTH);
        tabs.addTab("Listing",new JScrollPane(listing));
        tabs.addTab("C",new JScrollPane(source));
        tabs.addTab("p-code",new JScrollPane(pcode));
        var flow=new JSplitPane(JSplitPane.VERTICAL_SPLIT,new JScrollPane(graph),new JScrollPane(edges));
        flow.setResizeWeight(0.7);
        tabs.addTab("Flow",flow);
        tabs.addTab("Trials",new JScrollPane(trials));
        tabs.addTab("References",new JScrollPane(refs));
        tabs.addTab("Strings",new JScrollPane(strings));
        tabs.addTab("Symbols",new JScrollPane(symbols));
        tabs.addTab("Variables",new JScrollPane(locals));
        add(tabs,BorderLayout.CENTER);
        clear();
    }

    private static JTextArea text(String name) {
        var area=new JTextArea();
        area.setName(name);
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED,Font.PLAIN,area.getFont().getSize()));
        area.setBorder(BorderFactory.createEmptyBorder(6,6,6,6));
        return area;
    }

    private static void show(JTextArea area,String content) {
        area.setText(content);
        area.setCaretPosition(0);
    }

    public boolean automatic() {return auto.isSelected();}
    public boolean dynamic() {return emulate.isSelected();}

    public void trials(String label,String text) {
        show(trials,text);
        trialState.setText(label);
    }

    public void clear() {
        trace=List.of();
        traceSpace="";
        begin();
    }

    public void begin() {
        report=null;
        trials("","");
        title.setText("Use Analyze Function in the Listing or Decompiler.");
        tabs.setSelectedIndex(0);
        for (var area:List.of(listing,pcode,source,refs,symbols,strings,locals,edges)) {
            area.setText("");
        }
        graph.render(List.of(),List.of(),List.of());
    }

    public void present(FunctionReport data,long revision,boolean cancelled) {
        if (cancelled) {
            return;
        }
        if (revision!=data.revision()) {
            clear();
            title.setText("Program changed. Analyze this function again.");
            return;
        }
        report=data;
        title.setText(String.format(Locale.ROOT,"%s  0x%016x   %s    ·    %s",report.space(),
            report.entry(),report.name(),report.status()));
        StringBuilder assembly=new StringBuilder(report.prototype()).append("\n\n");
        StringBuilder ops=new StringBuilder();
        for (Instruction row:report.listing()) {
            String address=String.format(Locale.ROOT,"%016x  ",row.address());
            assembly.append(address).append(row.assembly()).append('\n');
            ops.append(address).append(row.assembly()).append("\n    ")
                .append(String.join("\n    ",row.pcode())).append('\n');
        }
        show(listing,assembly.toString());
        show(pcode,ops.toString());
        show(source,report.decompiled().isBlank() ? report.status() : report.decompiled());
        show(refs,String.join("\n",report.references()));
        show(symbols,String.join("\n",report.symbols()));
        show(strings,String.join("\n",report.strings()));
        show(locals,String.join("\n",report.locals()));
        draw();
    }

    public void overlay(long revision,String space,List<Step> steps) {
        traceRevision=revision;
        traceSpace=space;
        trace=List.copyOf(steps);
        draw();
    }

    public String flow() { return edges.getText(); }

    private void draw() {
        if (report!=null) {
            boolean same=traceRevision==report.revision() && traceSpace.equals(report.space());
            show(edges,graph.render(report.listing(),report.edges(),same?trace:List.of()));
        }
    }
}
