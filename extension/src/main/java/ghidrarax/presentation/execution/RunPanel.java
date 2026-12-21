package ghidrarax.presentation.execution;

import static ghidrarax.application.execution.Model.*;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JToggleButton;
import javax.swing.ListSelectionModel;
import javax.swing.table.AbstractTableModel;

/** Read-only history. A row selection never moves the host Listing. */
public final class RunPanel extends JPanel {
    private static final long serialVersionUID = 1L;
    private final JLabel status = new JLabel();
    private final JLabel next = new JLabel();
    private final JToggleButton header = new JToggleButton("Execution history",true);
    private final JTextField inputs = new JTextField();
    private final JTextArea raw = new JTextArea();
    private transient List<Note> notes = List.of();
    private final Steps rows = new Steps();
    private final JTable table = new JTable(rows);
    private final JButton origin = new JButton("Source step");
    private final JButton reviewStep = new JButton("Review step");
    private final JButton listing = new JButton("Go to Listing");
    private transient int sourceRow = -1;
    private transient long run;
    private final JToggleButton changed = new JToggleButton("Changes only");

    public RunPanel(Consumer<String> commands) {
        super(new BorderLayout(0,6));
        setBorder(BorderFactory.createEmptyBorder(8,8,8,8));
        setPreferredSize(new Dimension(620,360));
        JPanel top = new JPanel();
        top.setLayout(new BoxLayout(top,BoxLayout.Y_AXIS));
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEADING,4,0));
        for (String name : List.of("Run","Step","Cancel","Reset","Inspector")) {
            JButton button = new JButton(name);
            String command = name.equals("Inspector") ? "inspect" : name.toLowerCase(Locale.ROOT);
            button.setName(command);
            button.addActionListener(event -> commands.accept(command));
            bar.add(button);
        }
        top.add(bar);
        JPanel form = new JPanel(new BorderLayout(6,0));
        inputs.setName("inputs");
        inputs.setToolTipText("RAX=0x10 EDI=1   or   X0=0x10 W1=1");
        var label=new JLabel("Inputs");
        label.setLabelFor(inputs);
        label.setForeground(accent(0x674292,0xc3b2d5));
        form.add(label,BorderLayout.WEST);
        form.add(inputs,BorderLayout.CENTER);
        var apply=new JButton("Apply and reset");
        apply.setName("apply");
        apply.addActionListener(event -> commands.accept("apply"));
        inputs.addActionListener(event -> apply.doClick(0));
        form.add(apply,BorderLayout.EAST);
        top.add(form);
        JPanel summary = new JPanel(new BorderLayout());
        header.setName("history");
        header.setHorizontalAlignment(JToggleButton.LEADING);
        summary.add(header, BorderLayout.CENTER);
        var review=new JPanel(new FlowLayout(FlowLayout.TRAILING,4,0));
        origin.setName("source");
        origin.addActionListener(event -> select(sourceRow));
        listing.setName("listing");
        listing.addActionListener(event -> commands.accept("listing"));
        reviewStep.setName("reviewStep");
        reviewStep.addActionListener(event -> commands.accept("reviewStep"));
        review.add(origin);
        review.add(reviewStep);
        review.add(listing);
        review.add(changed);
        summary.add(review, BorderLayout.EAST);
        top.add(summary);
        add(top, BorderLayout.NORTH);

        Font code = new Font(Font.MONOSPACED, Font.PLAIN, getFont().getSize());
        table.setFont(code);
        table.setRowHeight(code.getSize()+12);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setSelectionBackground(accent(0xdce7f8,0x303e53));
        table.setSelectionForeground(accent(0x325189,0xacbfdd));
        table.getSelectionModel().addListSelectionListener(event -> detail());
        changed.setName("changed");
        changed.addActionListener(event -> detail());
        raw.setFont(code);
        raw.setEditable(false);
        raw.setForeground(accent(0x47724a,0xa7d5ab));
        raw.setName("detail");
        JSplitPane history = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
            new JScrollPane(table),new JScrollPane(raw));
        history.setResizeWeight(0.55);
        history.setBorder(BorderFactory.createEmptyBorder());
        header.addActionListener(event -> history.setVisible(header.isSelected()));
        add(history, BorderLayout.CENTER);

        JPanel bottom = new JPanel(new BorderLayout(8,0));
        status.setName("status");
        next.setName("next");
        next.setForeground(accent(0x825d45,0xe4bfa4));
        next.setFont(code);
        bottom.add(status, BorderLayout.CENTER);
        bottom.add(next, BorderLayout.EAST);
        add(bottom,BorderLayout.SOUTH);
        clear();
    }

    private Color accent(int light,int dark) {
        return new Color(getBackground().getGreen() < 128 ? dark : light);
    }

    private static String hex(long pc) {
        return String.format(Locale.ROOT,"0x%016X",pc);
    }

    private static String display(Cell value) {
        StringBuilder result = new StringBuilder(value.name()).append("   0x");
        for (int i=(value.width()-1)/4; i>=0; --i) {
            long mask = ((1L << Math.min(4,value.width()-4*i))-1) << (4*i);
            result.append((value.known() & mask) == mask ?
                Character.forDigit((int)((value.bits() & mask) >>> (i*4)),16) : '?');
        }
        return result.toString();
    }

    public Location selected(Target target) {
        Step step=rows.steps.get(table.getSelectedRow());
        return new Location(target.session(),run,step.sequence(),target.program(),
            target.revision(),target.space(),step.input().pc());
    }

    private void select(int index) {
        table.setRowSelectionInterval(index,index);
        table.scrollRectToVisible(table.getCellRect(index,0,true));
    }

    private void resetReview() {
        listing.setEnabled(false);
        reviewStep.setEnabled(false);
        origin.setText("Source step");
        origin.setEnabled(false);
        sourceRow=-1;
    }

    private void detail() {
        resetReview();
        int index = table.getSelectedRow();
        if (index < 0) {
            raw.setText("");
            return;
        }
        listing.setEnabled(true);
        reviewStep.setEnabled(true);
        Step step = rows.steps.get(index);
        StringBuilder content = new StringBuilder(step.change().rule()).append("   ")
            .append(step.change().route()).append('\n');
        if (!changed.isSelected()) {
            for (Cell value : step.input().reads()) {
                if (notes.stream().anyMatch(info -> info.sequence()==step.sequence() &&
                        info.reads().contains(value.name()))) {
                    content.append("Read    ").append(display(value)).append('\n');
                }
            }
        }
        for (Cell value : step.change().writes()) {
            content.append("Write   ").append(display(value)).append('\n');
        }
        for (Note note : notes) {
            if (note.sequence()!=step.sequence()) {
                continue;
            }
            if (note.producer()!=null) {
                for (int i=0;i<index;i++) {
                    if (rows.steps.get(i).sequence()==note.producer()) {
                        sourceRow=i;
                        origin.setText("Source #" + note.producer());
                        origin.setEnabled(true);
                        break;
                    }
                }
            }
            if (note.condition()!=null) {
                content.append(note.condition()).append(note.taken() ? " · taken" : " · fallthrough")
                    .append(note.producer()==null ? " · entry" : " · from #" + note.producer())
                    .append(" · visits ").append(note.visits()).append('\n');
            }
            if (!note.assumptions().isEmpty()) {
                content.append("Assumptions   ").append(String.join(", ",note.assumptions())).append('\n');
            }
        }
        raw.setText(content.toString());
        raw.setCaretPosition(0);
    }

    public void showRun(Snapshot snapshot) {
        header.setText("Run #" + snapshot.run() + "    " + snapshot.confirmed() + " confirmed");
        run = snapshot.run();
        notes = snapshot.notes();
        rows.steps = snapshot.steps();
        rows.fireTableDataChanged();
        if (!rows.steps.isEmpty()) {
            int last = rows.steps.size()-1;
            select(last);
        }
        status(snapshot.state());
        next.setText("PC  " + hex(snapshot.pc()));
    }

    public void status(String message) { status.setText(message); }

    public void clear() {
        resetReview();
        inputs.setText("");
        notes = List.of();
        rows.steps = List.of();
        rows.fireTableDataChanged();
        raw.setText("");
        next.setText("");
        header.setText("Execution history");
        status("Select a contiguous instruction range in the Listing.");
    }

    public void setInputs(String text) {inputs.setText(text);}

    public String inputs() { return inputs.getText(); }

    public String details() { return raw.getText(); }

    private static final class Steps extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private static final List<String> HEADINGS = List.of("Step","Address","Route","Rule");
        private transient List<Step> steps = List.of();
        @Override public int getColumnCount() { return HEADINGS.size(); }
        @Override public int getRowCount() { return steps.size(); }
        @Override public String getColumnName(int column) { return HEADINGS.get(column); }
        @Override public Object getValueAt(int row,int column) {
            Step step = steps.get(row);
            return switch (column) {
                case 0 -> step.sequence();
                case 1 -> hex(step.input().pc());
                case 2 -> step.change().route();
                default -> step.change().rule();
            };
        }
    }
}
