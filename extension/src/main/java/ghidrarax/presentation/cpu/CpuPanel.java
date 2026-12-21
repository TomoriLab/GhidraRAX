package ghidrarax.presentation.cpu;

import ghidrarax.application.cpu.CpuImage;
import ghidrarax.application.cpu.Setup;
import ghidrarax.application.cpu.Watches;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.util.List;
import java.util.Locale;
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

/** CPU inputs are staged locally until the user starts a new run. */
public final class CpuPanel extends JPanel {
    private static final long serialVersionUID=1L;
    private final JComboBox<Long> sessions=new JComboBox<>();
    private final JComboBox<Long> points=new JComboBox<>();
    private final JComboBox<String> mode=new JComboBox<>(new String[]{"User","System"});
    private final JLabel status=new JLabel();
    private final JTextField arguments=new JTextField(20);
    private final JTextArea mappings=area("mappings",true);
    private final JTextArea stubs=area("stubs",true);
    private final JTextArea watches=area("watches",true);
    private final JTextArea details=area("cpuDetail",false);
    private final transient Consumer<String> commands;

    public CpuPanel(Consumer<String> commands) {
        super(new BorderLayout(0,6));
        this.commands=commands;
        setBorder(BorderFactory.createEmptyBorder(8,8,8,8));
        var top=new JPanel();
        top.setLayout(new BoxLayout(top,BoxLayout.Y_AXIS));
        var row=new JPanel(new FlowLayout(FlowLayout.LEADING,4,0));
        sessions.setName("sessions");
        row.add(new JLabel("Session"));
        row.add(sessions);
        row.add(button("switch","Select"));
        row.add(button("closeCpu","Close"));
        row.add(new JLabel("Next session"));
        mode.setName("mode");
        row.add(mode);
        row.add(button("checkpoint","Save checkpoint"));
        top.add(row);

        var history=new JPanel(new FlowLayout(FlowLayout.LEADING,4,0));
        points.setName("points");
        history.add(new JLabel("Checkpoint"));
        history.add(points);
        history.add(button("compare","Compare"));
        history.add(button("restore","Restore"));
        history.add(button("fork","Fork"));
        history.add(button("forget","Remove"));
        top.add(history);
        add(top,BorderLayout.NORTH);

        var controls=new JPanel(new BorderLayout(0,4));
        var args=new JPanel(new BorderLayout(4,0));
        args.add(new JLabel("Integer arguments"),BorderLayout.WEST);
        arguments.setName("arguments");
        args.add(arguments,BorderLayout.CENTER);
        controls.add(args,BorderLayout.NORTH);
        var editors=new JTabbedPane();
        editors.addTab("Memory",editor(mappings,"Address  bytes  permissions  [hex]","0x5000  256  rw  7465737400"));
        editors.addTab("Watch",editor(watches,"x | r | w    address  bytes  stop | log","x  0x401008  1  stop"));
        editors.addTab("Calls",editor(stubs,"Address  symbol  return  [address  hex]","0x401100  local  1"));
        controls.add(editors,BorderLayout.CENTER);
        var commit=new JPanel(new FlowLayout(FlowLayout.LEADING,4,0));
        commit.add(button("configure","Apply and reset"));
        commit.add(button("arm","Update watches"));
        controls.add(commit,BorderLayout.SOUTH);

        var split=new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,controls,new JScrollPane(details));
        split.setResizeWeight(0.5);
        split.setBorder(BorderFactory.createEmptyBorder());
        add(split,BorderLayout.CENTER);
        status.setName("cpuStatus");
        status.setForeground(new Color(getBackground().getGreen()<128?0xacbfdd:0x325189));
        add(status,BorderLayout.SOUTH);
        clear();
    }

    private JButton button(String id,String label) {
        var button=new JButton(label);
        button.setName(id);
        button.addActionListener(event->commands.accept(id));
        return button;
    }

    private static JTextArea area(String name,boolean editable) {
        var area=new JTextArea();
        area.setName(name);
        area.setEditable(editable);
        area.setFont(new Font(Font.MONOSPACED,Font.PLAIN,area.getFont().getSize()));
        area.setBorder(BorderFactory.createEmptyBorder(5,5,5,5));
        return area;
    }

    private static JPanel editor(JTextArea area,String description,String example) {
        var form=new JPanel(new BorderLayout(0,4));
        form.add(new JLabel(description),BorderLayout.NORTH);
        form.add(new JScrollPane(area),BorderLayout.CENTER);
        var hint=new JLabel(example);
        hint.setFont(area.getFont());
        form.add(hint,BorderLayout.SOUTH);
        return form;
    }

    public Setup form() {
        return new Setup(arguments.getText(),mappings.getText(),stubs.getText(),watches.getText(),
            mode.getSelectedIndex()==0);
    }

    public void edit(Setup form) {
        arguments.setText(form.arguments());
        mappings.setText(form.mappings());
        stubs.setText(form.stubs());
        watches.setText(form.watches());
    }

    public long selectedSession() {
        return java.util.Objects.requireNonNullElse((Long)sessions.getSelectedItem(),0L);
    }

    public long selectedPoint() {
        return java.util.Objects.requireNonNullElse((Long)points.getSelectedItem(),0L);
    }

    public void list(List<Long> ids,long active,List<Long> checkpointIds) {
        sessions.removeAllItems();
        ids.forEach(sessions::addItem);
        sessions.setSelectedItem(active);
        long selected=selectedPoint();
        points.removeAllItems();
        checkpointIds.forEach(points::addItem);
        if (checkpointIds.contains(selected)) {
            points.setSelectedItem(selected);
        }
    }

    public void status(String message) { status.setText(message); }

    public void show(String message,CpuImage image,List<Watches.Hit> events,String extra) {
        status(message);
        var text=new StringBuilder(extra);
        text.append(String.format(Locale.ROOT,"%s    PC 0x%016x%n",image.userMode()?"User":"System",image.pc()));
        for (var region:image.regions()) {
            text.append(String.format(Locale.ROOT,"0x%016x   %8d bytes   %s%s%n",region.base(),
                region.size(),region.read()?"r":"-",region.write()?"w":"-"));
        }
        for (var event:events) {
            text.append(String.format(Locale.ROOT,"#%d  %s 0x%x (%d) @ 0x%x%n",event.sequence(),
                event.rule().action(),event.address(),event.size(),event.pc()));
        }
        for (var cell:image.cells()) {
            text.append(String.format(Locale.ROOT,"%-20s   %016x  mask %016x  %s  %s%n",cell.name(),
                cell.bits(),cell.known(),cell.unknown(),image.sources().getOrDefault(cell.name(),"")));
        }
        details.setText(text.toString());
        details.setCaretPosition(0);
    }

    public void clear() {
        edit(new Setup("","","","",true));
        sessions.removeAllItems();
        points.removeAllItems();
        details.setText("");
        status("Open a CPU session from the Listing.");
    }
}
