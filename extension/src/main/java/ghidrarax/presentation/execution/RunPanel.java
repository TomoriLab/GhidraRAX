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
    private final JSplitPane history;
    private final javax.swing.JTabbedPane details=new javax.swing.JTabbedPane();
    private final JButton origin = new JButton("Source step");
    private final JButton reviewStep = new JButton("Review step");
    private final JButton listing = new JButton("Go to Listing");
    private transient int sourceRow = -1;
    private transient long run;
    private final JToggleButton changed = new JToggleButton("Changes only");

    private final JButton primary=new JButton("Run");
    private final JLabel target=new JLabel();
    private final JLabel totals=new JLabel();
    private final JTextArea comparison=new JTextArea();
    private final JToggleButton all=new JToggleButton("All registers");
    private String submitted="";
    private String primaryAction="run";
    private transient List<Cell> entry=List.of();
    private transient List<Cell> latest=List.of();
    private final transient java.util.function.LongConsumer reviewed;

    public RunPanel(Consumer<String> commands) {
        this(commands,offset->{});
    }

    public RunPanel(Consumer<String> commands,java.util.function.LongConsumer reviewed) {
        super(new BorderLayout(0,3));
        this.reviewed=reviewed;
        setBorder(BorderFactory.createEmptyBorder(4,8,4,8));
        setPreferredSize(new Dimension(820,442));
        var code=new Font(Font.MONOSPACED,Font.PLAIN,getFont().getSize());
        JPanel top=new JPanel();
        top.setLayout(new java.awt.GridLayout(2,1,0,1));
        var bar=new JPanel(new FlowLayout(FlowLayout.LEADING,4,2));
        var badge=new JLabel("EMULATE");
        badge.setBorder(BorderFactory.createEmptyBorder(0,6,0,8));
        badge.setForeground(accent(0x9c3b4b,0xe6a5b1));
        bar.add(badge);
        primary.setName("run");
        primary.addActionListener(event->{
            if ("edit".equals(primaryAction)) {
                inputs.requestFocusInWindow();
                inputs.selectAll();
            } else {
                commands.accept(primaryAction);
            }
        });
        primary.setOpaque(true);
        primary.setBackground(accent(0xdce7f8,0x303e53));
        primary.setForeground(accent(0x254777,0xdce7f8));
        bar.add(primary);
        for (String name : List.of("Step","Cancel","Reset","Inspector","Copy")) {
            JButton button=new JButton(name);
            String command=name.equals("Inspector")?"inspect":name.toLowerCase(Locale.ROOT);
            button.setName(command);
            button.addActionListener(event->commands.accept(command));
            bar.add(button);
        }
        for (var control:bar.getComponents()) {
            if (control instanceof JButton button) {
                button.setMargin(new java.awt.Insets(3,7,3,7));
            }
        }
        var stripe=new JPanel(new BorderLayout(6,0));
        stripe.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createMatteBorder(0,3,0,0,accent(0x325189,0xacbfdd)),
            BorderFactory.createEmptyBorder(4,8,4,8)));
        stripe.setBackground(accent(0xe6eefb,0x303e53));
        target.setForeground(accent(0x254777,0xdce7f8));
        target.setName("target");
        target.setFont(code);
        stripe.add(target,BorderLayout.CENTER);
        JPanel form=new JPanel(new BorderLayout(8,0));
        form.setBorder(BorderFactory.createEmptyBorder(2,4,4,4));
        inputs.setName("inputs");
        inputs.setFont(code);
        inputs.setToolTipText("RAX=0x10 EDI=1   or   X0=0x10 W1=1");
        var label=new JLabel("Inputs");
        label.setLabelFor(inputs);
        label.setForeground(accent(0x674292,0xc3b2d5));
        form.add(label,BorderLayout.WEST);
        form.add(inputs,BorderLayout.CENTER);
        var apply=new JButton("Apply and reset");
        apply.setName("apply");
        apply.addActionListener(event->commands.accept("apply"));
        inputs.addActionListener(event->apply.doClick(0));
        bind(inputs,"ESCAPE","restoreInputs",()->inputs.setText(submitted));
        form.add(apply,BorderLayout.EAST);

        JPanel summary=new JPanel(new BorderLayout(12,0));
        header.setName("history");
        header.setHorizontalAlignment(JToggleButton.LEADING);
        bind(header,"ENTER","toggleHistory",()->header.doClick(0));
        summary.add(header,BorderLayout.WEST);
        totals.setName("totals");
        totals.setHorizontalAlignment(JLabel.TRAILING);
        summary.add(totals,BorderLayout.CENTER);
        top.add(new DockRow(stripe,summary,true));
        top.add(new DockRow(bar,form,false));
        add(top,BorderLayout.NORTH);

        table.setName("steps");
        table.setFont(code);
        table.setRowHeight(code.getSize()+14);
        table.setShowVerticalLines(false);
        table.setGridColor(accent(0xd4dce6,0x383e48));
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setSelectionBackground(accent(0xdce7f8,0x303e53));
        table.setSelectionForeground(accent(0x325189,0xacbfdd));
        var columns=table.getColumnModel();
        int glyph=table.getFontMetrics(code).charWidth('0');
        columns.getColumn(0).setMaxWidth(8*glyph);
        columns.getColumn(1).setMinWidth(19*glyph);
        columns.getColumn(2).setPreferredWidth(15*glyph);
        columns.getColumn(3).setPreferredWidth(20*glyph);
        table.getSelectionModel().addListSelectionListener(event->detail());
        bind(table,"ENTER","listing",()->listing.doClick(0));
        table.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mouseClicked(java.awt.event.MouseEvent click) {
                if (click.getClickCount()==2 && table.rowAtPoint(click.getPoint())>=0) {
                    listing.doClick(0);
                }
            }
        });
        raw.setFont(code);
        raw.setEditable(false);
        raw.setName("detail");
        raw.setBorder(BorderFactory.createEmptyBorder(5,8,5,8));
        comparison.setFont(code);
        comparison.setEditable(false);
        comparison.setName("registerDelta");
        comparison.setForeground(accent(0x365e3b,0xa7d5ab));
        comparison.setBorder(BorderFactory.createEmptyBorder(5,8,5,8));
        for (var area:List.of(raw,comparison)) {
            area.setLineWrap(true);
            area.setWrapStyleWord(true);
        }
        details.addTab("Step evidence",new JScrollPane(raw));
        var registers=new JPanel(new BorderLayout());
        registers.add(new JScrollPane(comparison),BorderLayout.CENTER);
        all.setName("allRegisters");
        all.addActionListener(event->registers());
        registers.add(all,BorderLayout.EAST);
        details.addTab("Changes since entry",registers);
        history=new JSplitPane(JSplitPane.VERTICAL_SPLIT,new JScrollPane(table),details);
        history.setResizeWeight(0.42);
        history.setBorder(BorderFactory.createEmptyBorder());
        header.addActionListener(event->history.setVisible(header.isSelected()));
        add(history,BorderLayout.CENTER);
        JPanel bottom=new JPanel(new BorderLayout(8,4));
        var review=new JPanel(new FlowLayout(FlowLayout.LEADING,4,0));
        origin.setName("source");
        origin.addActionListener(event->select(sourceRow));
        listing.setName("listing");
        listing.addActionListener(event->commands.accept("listing"));
        reviewStep.setName("reviewStep");
        reviewStep.addActionListener(event->commands.accept("reviewStep"));
        changed.setName("changed");
        changed.setText("Writes only");
        changed.addActionListener(event->detail());
        review.add(origin);
        review.add(reviewStep);
        review.add(listing);
        review.add(changed);
        status.setName("status");
        next.setName("next");
        next.setForeground(accent(0x825d45,0xe4bfa4));
        next.setFont(code);
        bottom.add(status,BorderLayout.CENTER);
        bottom.add(next,BorderLayout.EAST);
        add(new DockRow(review,bottom,false),BorderLayout.SOUTH);
        clear();
    }

    private boolean wide() {
        return getWidth()>=65*getFont().getSize();
    }

    @Override public void doLayout() {
        int orientation=wide()?JSplitPane.HORIZONTAL_SPLIT:JSplitPane.VERTICAL_SPLIT;
        if (history.getOrientation()!=orientation) {
            history.setOrientation(orientation);
            history.setDividerLocation(-1);
        }
        details.setTabPlacement(wide() && getHeight()<250?
            javax.swing.JTabbedPane.LEFT:javax.swing.JTabbedPane.TOP);
        super.doLayout();
    }

    /** CodeBrowser opens a shallow bottom dock. Pair the controls when their labels fit
     * and keep the same focus owners while resizing the dock or changing font scale. */
    private final class DockRow extends JPanel {
        private static final long serialVersionUID=1L;
        private final JPanel left;
        private final JPanel right;
        private final boolean stretchLeft;

        DockRow(JPanel left,JPanel right,boolean stretchLeft) {
            super(null);
            this.left=left;
            this.right=right;
            this.stretchLeft=stretchLeft;
            add(left);
            add(right);
        }

        @Override public Dimension getPreferredSize() {
            var a=left.getPreferredSize();
            var b=right.getPreferredSize();
            return new Dimension(Math.max(a.width,b.width),
                wide()?Math.max(a.height,b.height):a.height+b.height+3);
        }

        @Override public void doLayout() {
            var a=left.getPreferredSize();
            if (wide()) {
                int split=stretchLeft?getWidth()-right.getPreferredSize().width-12:a.width;
                left.setBounds(0,0,split,getHeight());
                right.setBounds(split+12,0,getWidth()-split-12,getHeight());
            } else {
                left.setBounds(0,0,getWidth(),a.height);
                right.setBounds(0,a.height+3,getWidth(),getHeight()-a.height-3);
            }
        }
    }

    private static void bind(javax.swing.JComponent component,String key,String name,Runnable action) {
        component.getInputMap().put(javax.swing.KeyStroke.getKeyStroke(key),name);
        component.getActionMap().put(name,new javax.swing.AbstractAction() {
            private static final long serialVersionUID=1L;
            @Override public void actionPerformed(java.awt.event.ActionEvent event) {action.run();}
        });
    }

    private static String evidence(Cell cell) {
        return display(cell)+"  ·  "+cell.width()+"b   mask "+hex(cell.known())+
            "   "+cell.unknown().stream().map(r->r.reason()+"["+r.start()+"+"+r.length()+"]")
                .collect(java.util.stream.Collectors.joining(", "));
    }

    private void registers() {
        var before=new java.util.LinkedHashMap<String,Cell>();
        entry.forEach(cell->before.put(cell.name(),cell));
        var text=new StringBuilder();
        for (Cell now:latest) {
            if (now.name().startsWith("ram@")) {
                continue;
            }
            Cell prior=before.get(now.name());
            boolean same=prior!=null && prior.bits()==now.bits() && prior.known()==now.known()
                && prior.unknown().equals(now.unknown());
            if (!same || all.isSelected()) {
                text.append(prior==null?"untracked":display(prior)).append(" → ").append(evidence(now)).append('\n');
            }
        }
        comparison.setText(text.toString());
        comparison.setCaretPosition(0);
    }

    public void summary(String name,Target range,List<Cell> start,List<Cell> current,long nanos,
            long mapped,long capacity,long selected) {
        String arch=range.language().startsWith("AARCH64")?"AArch64":"x86-64";
        target.setText(String.format(Locale.ROOT,"%s   0x%X–0x%X   %s",arch,range.start(),range.end()-1,name));
        target.setToolTipText(target.getText());
        String stats=String.format(Locale.ROOT,"%s selected  ·  %.1f / %d MiB  ·  %.1f ms",
            selected>100_000?"100k+":Long.toString(selected),mapped/1048576.0,capacity>>20,nanos/1_000_000.0);
        totals.setText(stats);
        totals.setToolTipText(stats);
        entry=List.copyOf(start);
        latest=List.copyOf(current);
        registers();
    }

    public Color pcColor() {return accent(0xf7e8de,0x614335);}
    public Color selectionColor() {return accent(0xdce7f8,0x303e53);}

    public String copyText() {
        return header.getText()+"\n"+status.getText()+"   "+next.getText()+"\n"+raw.getText();
    }

    private void configurePrimary(String state) {
        if ("Stopped(MissingInput)".equals(state)) {
            primary.setText("Edit inputs");
            primaryAction="edit";
        } else if (state.startsWith("Stopped(")) {
            primary.setText("Rerun");
            primaryAction="rerun";
        } else {
            primary.setText("Run");
            primaryAction="run";
        }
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
        reviewed.accept(step.input().pc());
        var bytes=step.input().code().stream().map(n->java.util.HexFormat.of().toHexDigits(n.byteValue()))
            .collect(java.util.stream.Collectors.joining(" "));
        StringBuilder content = new StringBuilder("#").append(step.sequence()).append("    ")
            .append(hex(step.input().pc())).append("    ").append(bytes).append("    ")
            .append(step.change().rule()).append("   ")
            .append(step.change().route()).append('\n');
        if (!changed.isSelected()) {
            for (Cell value : step.input().reads()) {
                if (notes.stream().anyMatch(info -> info.sequence()==step.sequence() &&
                        info.reads().contains(value.name()))) {
                    content.append("Read    ").append(evidence(value)).append('\n');
                }
            }
        }
        for (Cell value : step.change().writes()) {
            content.append("Write   ").append(evidence(value)).append('\n');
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
        configurePrimary(snapshot.state());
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

    public void status(String message) {
        status.setText(message);
        status.setToolTipText(message);
    }

    public void clear() {
        resetReview();
        configurePrimary("Ready");
        setInputs("");
        target.setText("Choose Emulate Selection, Basic Block or Function");
        totals.setText("");
        entry=latest=List.of();
        comparison.setText("");
        notes = List.of();
        rows.steps = List.of();
        rows.fireTableDataChanged();
        raw.setText("");
        next.setText("");
        header.setText("Execution history");
        status("Select a contiguous instruction range in the Listing.");
    }

    public void setInputs(String text) {
        submitted=text;
        inputs.setText(text);
    }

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
