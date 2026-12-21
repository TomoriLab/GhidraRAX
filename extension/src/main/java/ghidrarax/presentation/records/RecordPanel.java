package ghidrarax.presentation.records;

import ghidrarax.application.records.Recording;
import ghidrarax.application.records.Reports.Section;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;

/** Collect inputs on the event thread. Only a separate export action writes a preview. */
public final class RecordPanel extends JPanel {
    private static final long serialVersionUID=1L;
    public record Form(String folder,String label,String query,boolean scope,Recording left,Recording right,
            String sequence,Set<Section> sections,int first,int second,String address,String other,String draft) {}

    private final JTextField folder=new JTextField(26);
    private final JTextField label=new JTextField("Analysis",14);
    private final JTextField query=new JTextField(13);
    private final JTextField sequence=new JTextField("1",4);
    private final JTextField draft=new JTextField(24);
    private final JTextField firstAddress=new JTextField(14);
    private final JTextField secondAddress=new JTextField(14);
    private final JComboBox<Recording> left=new JComboBox<>();
    private final JComboBox<Recording> right=new JComboBox<>();
    private final JComboBox<String> first=new JComboBox<>();
    private final JComboBox<String> second=new JComboBox<>();
    private final JCheckBox scope=new JCheckBox("Current program",true);
    private final transient Map<Section,JCheckBox> sections=new EnumMap<>(Section.class);
    private final transient Consumer<String> commands;
    private final JLabel state=new JLabel();
    private final JTextArea output=new JTextArea();
    private final JButton export;

    public RecordPanel(Consumer<String> commands,String directory) {
        super(new BorderLayout(0,6));
        this.commands=commands;
        setBorder(BorderFactory.createEmptyBorder(8,8,8,8));
        var top=new JPanel(new BorderLayout(0,4));
        folder.setText(directory);
        folder.setName("recordFolder");
        label.setName("recordLabel");
        var options=bar();
        options.add(new JLabel("Folder"));
        options.add(folder);
        options.add(new JLabel("Name"));
        options.add(label);
        options.add(button("saveTrace","Save CPU"));
        options.add(button("saveGuest","Save Linux"));
        top.add(options,BorderLayout.NORTH);
        var pages=new JTabbedPane();
        var saved=new JPanel(new BorderLayout());
        var search=bar();
        query.setName("recordSearch");
        scope.setName("currentOnly");
        search.add(query);
        search.add(scope);
        search.add(button("findRecords","Search"));
        search.add(button("replayRecord","Replay A"));
        search.add(button("compareRecords","Compare A / B"));
        saved.add(search,BorderLayout.NORTH);
        var selectors=bar();
        left.setName("leftRecord");
        right.setName("rightRecord");
        selectors.add(new JLabel("A"));
        selectors.add(left);
        selectors.add(new JLabel("B"));
        selectors.add(right);
        saved.add(selectors,BorderLayout.CENTER);
        pages.addTab("Records",saved);
        var report=new JPanel(new BorderLayout());
        var include=bar();
        for (var section:Section.values()) {
            String value=section.name().toLowerCase(java.util.Locale.ROOT);
            var box=new JCheckBox(value,true);
            box.setName("include"+section);
            sections.put(section,box);
            include.add(box);
        }
        report.add(include,BorderLayout.NORTH);
        var previews=bar();
        previews.add(button("reportRecord","Preview Markdown for A"));
        previews.add(new JLabel("Step"));
        sequence.setName("recordStep");
        previews.add(sequence);
        previews.add(button("ruleRecord","Preview YARA for A"));
        report.add(previews,BorderLayout.CENTER);
        pages.addTab("Report",report);
        var programs=new JPanel(new BorderLayout());
        first.setName("leftProgram");
        second.setName("rightProgram");
        firstAddress.setName("leftAddress");
        secondAddress.setName("rightAddress");
        var a=bar();
        a.add(button("browsePrograms","List programs"));
        a.add(first);
        a.add(firstAddress);
        a.add(button("batchPrograms","Query addresses"));
        programs.add(a,BorderLayout.NORTH);
        var b=bar();
        b.add(second);
        b.add(secondAddress);
        b.add(button("comparePrograms","Compare functions"));
        programs.add(b,BorderLayout.CENTER);
        pages.addTab("Live programs",programs);
        var migrate=bar();
        draft.setName("draftPath");
        migrate.add(new JLabel("Draft file"));
        migrate.add(draft);
        migrate.add(button("migrateRecord","Convert a copy"));
        pages.addTab("Migrate",migrate);
        top.add(pages,BorderLayout.CENTER);
        add(top,BorderLayout.NORTH);
        output.setName("recordPreview");
        output.setEditable(false);
        output.setFont(new Font(Font.MONOSPACED,Font.PLAIN,getFont().getSize()));
        output.setBorder(BorderFactory.createEmptyBorder(6,6,6,6));
        add(new JScrollPane(output),BorderLayout.CENTER);
        var status=new JPanel(new BorderLayout());
        state.setName("recordStatus");
        status.add(state,BorderLayout.CENTER);
        export=button("exportRecord","Export preview");
        status.add(export,BorderLayout.EAST);
        add(status,BorderLayout.SOUTH);
        clear();
    }

    private static JPanel bar() {return new JPanel(new FlowLayout(FlowLayout.LEADING,4,1));}

    private JButton button(String id,String text) {
        var button=new JButton(text);
        button.setName(id);
        button.setActionCommand(id);
        button.addActionListener(event->commands.accept(event.getActionCommand()));
        return button;
    }

    public Form form() {
        var include=EnumSet.noneOf(Section.class);
        sections.forEach((key,box)->{
            if (box.isSelected()) {
                include.add(key);
            }
        });
        return new Form(folder.getText(),label.getText(),query.getText(),scope.isSelected(),
            (Recording)left.getSelectedItem(),(Recording)right.getSelectedItem(),sequence.getText(),
            Set.copyOf(include),first.getSelectedIndex(),second.getSelectedIndex(),
            firstAddress.getText(),secondAddress.getText(),draft.getText());
    }

    public void programs(List<String> names) {
        first.removeAllItems();
        second.removeAllItems();
        names.forEach(name->{first.addItem(name);second.addItem(name);});
        status(names.size()+" open programs · use hexadecimal addresses");
    }

    public void list(List<Recording> records) {
        left.removeAllItems();
        right.removeAllItems();
        records.forEach(record->{left.addItem(record);right.addItem(record);});
    }

    public void show(String message,String preview,boolean exportable) {
        status(message);
        output.setText(preview);
        output.setCaretPosition(0);
        export.setEnabled(exportable);
    }
    public void status(String message) {state.setText(message);}
    public void clear() {
        list(List.of());
        programs(List.of());
        show("Save a run or open a local folder.","",false);
    }
}
