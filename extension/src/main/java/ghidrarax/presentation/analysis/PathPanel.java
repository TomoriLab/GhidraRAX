package ghidrarax.presentation.analysis;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.util.Locale;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;

public final class PathPanel extends JPanel {
    private static final long serialVersionUID=1L;
    private final JTextField symbol=new JTextField("RDI",6);
    private final JTextField lower=new JTextField("0x0",14);
    private final JSpinner size=new JSpinner(new SpinnerNumberModel(64,1,256,1));
    private final JLabel state=new JLabel();
    private final JTextArea report=new JTextArea();

    public PathPanel(Consumer<String> commands) {
        super(new BorderLayout(0,6));
        setBorder(BorderFactory.createEmptyBorder(8,8,8,8));
        var row=new JPanel(new FlowLayout(FlowLayout.LEADING,4,0));
        symbol.setName("symbol");
        lower.setName("first");
        size.setName("sampleSize");
        row.add(new JLabel("Register"));
        row.add(symbol);
        row.add(new JLabel("First value"));
        row.add(lower);
        row.add(new JLabel("Count"));
        row.add(size);
        var compare=new JButton("Compare paths");
        compare.setName("explore");
        compare.addActionListener(event->commands.accept("explore"));
        row.add(compare);
        var cancel=new JButton("Cancel");
        cancel.setName("cancelSearch");
        cancel.addActionListener(event->commands.accept("cancel"));
        row.add(cancel);
        add(row,BorderLayout.NORTH);
        report.setName("pathResult");
        report.setEditable(false);
        report.setFont(new Font(Font.MONOSPACED,Font.PLAIN,getFont().getSize()));
        report.setBorder(BorderFactory.createEmptyBorder(8,8,8,8));
        add(new JScrollPane(report),BorderLayout.CENTER);
        state.setName("pathState");
        state.setForeground(new Color(getBackground().getGreen()<128?0xc3b2d5:0x674292));
        add(state,BorderLayout.SOUTH);
        clear();
    }

    public void select(String language) {
        clear();
        symbol.setText(language.startsWith("AARCH64")?"X0":"RDI");
    }

    public String register() {return symbol.getText().strip().toUpperCase(Locale.ROOT);}
    public long first() {
        var text=lower.getText().strip();
        return text.startsWith("0x")?Long.parseUnsignedLong(text.substring(2),16):Long.parseUnsignedLong(text);
    }
    public int count() {return (Integer)size.getValue();}
    public void clear() {
        showReport("Confirm 1–64 steps, then sample up to 256 inputs.","");
    }

    public void showReport(String label,String text) {
        state.setText(label);
        report.setText(text);
        report.setCaretPosition(0);
    }
}
