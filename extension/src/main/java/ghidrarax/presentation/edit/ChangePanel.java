package ghidrarax.presentation.edit;

import static ghidrarax.application.edit.Review.*;
import ghidrarax.application.edit.Review;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.text.JTextComponent;

/** Review is an explicit edit action. Opening a step never selects or submits a change. */
public final class ChangePanel extends JPanel {
    private static final long serialVersionUID=1L;
    private final JLabel status=new JLabel();
    private final JTextArea detail=new JTextArea();
    private final transient Map<Field,JTextComponent> values=new EnumMap<>(Field.class);
    private final transient Map<Field,JCheckBox> selected=new EnumMap<>(Field.class);
    private final transient Map<Field,JCheckBox> confirmed=new EnumMap<>(Field.class);
    private final JButton submit=new JButton("Apply selected");
    private transient Baseline initial;
    private transient Review plan;
    private transient Supplier<Baseline> fresh;
    private transient Function<Review,Status> write;

    public ChangePanel() {
        super(new BorderLayout(0,6));
        setBorder(BorderFactory.createEmptyBorder(8,8,8,8));
        var rows=new JPanel();
        rows.setLayout(new BoxLayout(rows,BoxLayout.Y_AXIS));
        row(rows,Field.NAME,"Function",new JTextField());
        row(rows,Field.COMMENT,"Comment",new JTextArea(2,32));
        row(rows,Field.RETURN_TYPE,"Return type",new JTextField());
        values.get(Field.RETURN_TYPE).setToolTipText("void, int, u8/u16/u32/u64, char *, struct Entry*{0:u32:tag,8:u64:size}");
        add(rows,BorderLayout.NORTH);
        detail.setName("editDiff");
        detail.setEditable(false);
        detail.setFont(new Font(Font.MONOSPACED,Font.PLAIN,getFont().getSize()));
        detail.setBorder(BorderFactory.createEmptyBorder(6,6,6,6));
        add(new JScrollPane(detail),BorderLayout.CENTER);
        var bottom=new JPanel(new BorderLayout(6,6));
        status.setName("reviewStatus");
        status.setForeground(new Color(getBackground().getGreen()<128?0xe4bfa4:0x825d45));
        bottom.add(status,BorderLayout.CENTER);
        var actions=new JPanel(new FlowLayout(FlowLayout.TRAILING,4,0));
        var preview=new JButton("Preview");
        preview.setName("preview");
        preview.addActionListener(event->preview());
        var reject=new JButton("Reject");
        reject.setName("reject");
        reject.addActionListener(event->{
            discard();
            status.setText("Rejected · no changes");
        });
        submit.setName("approve");
        submit.addActionListener(event->apply());
        actions.add(preview);
        actions.add(reject);
        actions.add(submit);
        bottom.add(actions,BorderLayout.EAST);
        add(bottom,BorderLayout.SOUTH);
        clear("Use Review Function Changes or select an execution step.");
    }

    private void row(JPanel rows,Field field,String label,JTextComponent input) {
        var row=new JPanel(new BorderLayout(6,2));
        var include=new JCheckBox(label);
        include.setName("select"+field);
        var ack=new JCheckBox("Assumptions reviewed");
        ack.setName("ack"+field);
        input.setName("proposal"+field);
        selected.put(field,include);
        confirmed.put(field,ack);
        values.put(field,input);
        row.add(include,BorderLayout.WEST);
        row.add(input instanceof JTextArea?new JScrollPane(input):input,BorderLayout.CENTER);
        row.add(ack,BorderLayout.EAST);
        rows.add(row);
    }

    private void discard() {
        if (plan!=null) {
            plan.reject();
        }
        plan=null;
        submit.setEnabled(false);
        selected.values().forEach(button->button.setSelected(false));
        confirmed.values().forEach(button->button.setSelected(false));
    }

    public void clear(String message) {
        discard();
        values.values().forEach(input->input.setText(""));
        initial=null;
        fresh=null;
        write=null;
        detail.setText("");
        status.setText(message);
    }

    public void open(Supplier<Baseline> capture,Function<Review,Status> apply) {
        clear("Review");
        try {
            initial=capture.get();
            fresh=capture;
            write=apply;
            values.get(Field.NAME).setText(initial.name());
            values.get(Field.COMMENT).setText(initial.comment());
            values.get(Field.RETURN_TYPE).setText(initial.type());
            detail.setText(evidence());
            status.setText("Review · "+initial.source().kind());
        } catch (IllegalArgumentException unavailable) {
            clear(unavailable.getMessage());
        }
    }

    private String evidence() {
        var proof=initial.source();
        return initial.instance()+" / rev "+initial.revision()+"   "+initial.space()+
            " 0x"+Long.toHexString(initial.entry())+"\n"+proof.kind()+"   "+proof.rule()+
            "   0x"+Long.toHexString(proof.address())+"   "+proof.bytes()+"   session "+
            proof.session()+" / run "+proof.run()+" / #"+proof.sequence()+
            "\nAssumptions   "+proof.assumptions()+"   Known "+proof.known()+"   Verified "+proof.verified()+"\n";
    }

    private Map<Field,String> read() {
        var result=new EnumMap<Field,String>(Field.class);
        values.forEach((field,text)->result.put(field,text.getText()));
        return result;
    }

    private static Set<Field> checked(Map<Field,JCheckBox> choices) {
        var set=EnumSet.noneOf(Field.class);
        choices.forEach((field,button)->{
            if (button.isSelected()) {
                set.add(field);
            }
        });
        return set;
    }

    private void preview() {
        if (initial==null) {
            return;
        }
        discard();
        plan=new Review(initial,read());
        var text=new StringBuilder(evidence());
        var changes=new EnumMap<Field,Entry>(Field.class);
        changes.putAll(plan.diff());
        changes.forEach((field,item)->text.append('\n').append(field).append("\n− ").append(item.before())
            .append("\n+ ").append(item.after()).append('\n'));
        detail.setText(text.toString());
        detail.setCaretPosition(0);
        submit.setEnabled(!plan.diff().isEmpty());
        status.setText(plan.diff().size()+" changes · select each approved row");
    }

    private void apply() {
        try {
            if (!plan.approve(fresh.get(),read(),checked(selected),checked(confirmed))) {
                status.setText("Choose reviewed rows with valid evidence, then preview again.");
            } else {
                status.setText(write.apply(plan).name());
            }
        } catch (RuntimeException stale) {
            status.setText("Review expired · "+stale.getMessage());
        } finally {
            discard();
        }
    }
}
