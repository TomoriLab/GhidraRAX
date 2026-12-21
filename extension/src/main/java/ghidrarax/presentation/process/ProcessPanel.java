package ghidrarax.presentation.process;

import ghidrarax.application.process.GuestOptions;
import ghidrarax.application.process.ProcessReport;
import ghidrarax.application.process.ProcessReport.CallSite;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.util.List;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;

public final class ProcessPanel extends JPanel {
    private static final long serialVersionUID=1L;
    private final JComboBox<Long> sessions=new JComboBox<>();
    private final JComboBox<CallSite> sites=new JComboBox<>();
    private final JLabel status=new JLabel();
    private final JTextArea report=area("guestReport");
    private final JTextArea files=area("guestFiles");
    private final JTextArea args=area("guestArgs");
    private final JTextArea env=area("guestEnvironment");
    private final JTextArea input=area("guestInput");
    private final JTextField seed=new JTextField("7",6);
    private final transient Consumer<String> commands;

    public ProcessPanel(Consumer<String> commands) {
        super(new BorderLayout(0,6));
        this.commands=commands;
        setBorder(BorderFactory.createEmptyBorder(8,8,8,8));
        var top=new JPanel();
        top.setLayout(new BoxLayout(top,BoxLayout.Y_AXIS));
        var actions=new JPanel(new FlowLayout(FlowLayout.LEADING,4,0));
        sessions.setName("guestSessions");
        actions.add(sessions);
        actions.add(button("guestSwitch","Select"));
        actions.add(button("guestLoad","Load ELF"));
        actions.add(button("guestRun","Run"));
        actions.add(button("guestStep","Step"));
        actions.add(button("guestCancel","Pause"));
        actions.add(button("guestInspect","Inspector"));
        actions.add(button("guestClose","Close"));
        top.add(actions);
        var choices=new JPanel(new FlowLayout(FlowLayout.LEADING,4,0));
        choices.add(new JLabel("Seed"));
        seed.setName("guestSeed");
        choices.add(seed);
        sites.setName("guestSites");
        choices.add(sites);
        choices.add(button("guestGoto","Go to call"));
        top.add(choices);
        add(top,BorderLayout.NORTH);

        var tabs=new JTabbedPane();
        tabs.addTab("Files",new JScrollPane(files));
        tabs.addTab("argv",new JScrollPane(args));
        tabs.addTab("envp",new JScrollPane(env));
        tabs.addTab("stdin",new JScrollPane(input));
        tabs.setToolTipTextAt(0,"File index and absolute guest path per line. The first file is the executable.");
        tabs.setToolTipTextAt(1,"One argument per line after the program path.");
        tabs.setToolTipTextAt(2,"One NAME=value per line.");
        report.setEditable(false);
        var split=new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,tabs,new JScrollPane(report));
        split.setResizeWeight(0.35);
        split.setBorder(BorderFactory.createEmptyBorder());
        add(split,BorderLayout.CENTER);
        status.setName("processState");
        status.setForeground(new Color(getBackground().getGreen()<128?0xa7d5ab:0x47724a));
        add(status,BorderLayout.SOUTH);
        clear();
    }

    private static JTextArea area(String name) {
        var field=new JTextArea();
        field.setName(name);
        field.setFont(new Font(Font.MONOSPACED,Font.PLAIN,field.getFont().getSize()));
        field.setBorder(BorderFactory.createEmptyBorder(5,5,5,5));
        return field;
    }

    private JButton button(String id,String title) {
        var control=new JButton(title);
        control.setName(id);
        control.addActionListener(event->commands.accept(id));
        return control;
    }

    public void sources(List<String> images) {
        var text=new StringBuilder("Ghidra FileBytes · original imports\n");
        for (int i=0;i<images.size();i++) {
            text.append(i).append("   ").append(images.get(i)).append('\n');
        }
        report.setText(text+"\nOnly explicitly mapped files are visible to this guest.");
        status("Load ELF · "+String.join(", ",images));
    }

    public GuestOptions settings() {
        return new GuestOptions(files.getText(),args.getText(),env.getText(),input.getText(),
            Long.parseUnsignedLong(seed.getText().strip()));
    }

    public void edit(GuestOptions settings) {
        files.setText(settings.files());
        args.setText(settings.arguments());
        env.setText(settings.environment());
        input.setText(settings.input());
        seed.setText(Long.toUnsignedString(settings.seed()));
    }

    public void list(List<Long> ids,long selected) {
        sessions.removeAllItems();
        ids.forEach(sessions::addItem);
        sessions.setSelectedItem(selected);
    }

    public long selectedId() {return java.util.Objects.requireNonNullElse(selected(),0L);}
    public Long selected() {return (Long)sessions.getSelectedItem();}
    public CallSite site() {return (CallSite)sites.getSelectedItem();}

    public void present(ProcessReport data) {
        report.setText(data.text());
        report.setCaretPosition(0);
        sites.removeAllItems();
        data.sites().forEach(sites::addItem);
        status(data.snapshot().state()+"   ·   "+data.snapshot().confirmed()+" steps");
    }

    public void status(String text) {status.setText(text);}

    public void clear() {
        edit(new GuestOptions("0 /app","","LANG=C","",7));
        report.setText("");
        sessions.removeAllItems();
        sites.removeAllItems();
        status("Choose Emulate Linux Process from the Listing.");
    }
}
