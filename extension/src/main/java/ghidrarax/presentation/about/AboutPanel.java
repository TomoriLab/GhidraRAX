package ghidrarax.presentation.about;

import ghidrarax.application.records.Recording.Build;
import java.awt.BorderLayout;
import java.awt.Font;
import java.awt.Image;
import java.awt.datatransfer.StringSelection;
import javax.swing.BorderFactory;
import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;

/** Diagnostics are assembled only from the extension manifest, without a Program or session reference. */
public final class AboutPanel extends JPanel {
    private static final long serialVersionUID=1L;
    public AboutPanel(Build build) {
        super(new BorderLayout(16,12));
        setBorder(BorderFactory.createEmptyBorder(18,18,18,18));
        var emblem=new ImageIcon(AboutPanel.class.getResource("/images/ghidrarax.png"));
        add(new JLabel(new ImageIcon(emblem.getImage().getScaledInstance(124,124,Image.SCALE_SMOOTH))),
            BorderLayout.WEST);
        var title=new JLabel("GhidraRAX  "+build.product()+"    /    Ghidra "+build.ghidra());
        title.setFont(title.getFont().deriveFont(Font.BOLD,title.getFont().getSize()+5f));
        add(title,BorderLayout.NORTH);
        var diagnostics="product_version  "+build.product()+"\nghidra_version   "+build.ghidra()+
            "\nbuild_id         "+build.buildId()+"\nsource_revision  "+build.revision()+
            "\nprotocol_version "+build.protocol()+"\nschema_version   "+build.schema()+
            "\nrules            "+build.rules()+"\nprovenance       "+build.sources();
        var info=new JTextArea(diagnostics);
        info.setName("diagnostics");
        info.setEditable(false);
        info.setBorder(BorderFactory.createEmptyBorder(10,10,10,10));
        info.setFont(new Font(Font.MONOSPACED,Font.PLAIN,info.getFont().getSize()));
        add(new JScrollPane(info),BorderLayout.CENTER);
        var strip=new JPanel(new BorderLayout(4,4));
        strip.add(new JLabel("Worker only · Unicorn condition code helpers · LGPL-2.1-or-later"),BorderLayout.CENTER);
        var copy=new JButton("Copy diagnostics");
        copy.setName("copyDiagnostics");
        copy.addActionListener(event->getToolkit().getSystemClipboard().setContents(
            new StringSelection(diagnostics),null));
        strip.add(copy,BorderLayout.EAST);
        add(strip,BorderLayout.SOUTH);
    }
}
