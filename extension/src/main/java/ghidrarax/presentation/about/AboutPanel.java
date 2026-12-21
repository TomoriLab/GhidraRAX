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
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;

/** Diagnostics are assembled only from the extension manifest, without a Program or session reference. */
public final class AboutPanel extends JPanel {
    private static final long serialVersionUID=1L;
    public AboutPanel(Build build) {
        super(new BorderLayout(10,4));
        setBorder(BorderFactory.createEmptyBorder(5,10,5,10));
        var emblem=new ImageIcon(AboutPanel.class.getResource("/images/ghidrarax.png"));
        add(new JLabel(new ImageIcon(emblem.getImage().getScaledInstance(100,100,Image.SCALE_SMOOTH))),
            BorderLayout.WEST);
        var title=new JLabel("GhidraRAX  "+build.product()+"    /    Ghidra "+build.ghidra());
        title.setFont(title.getFont().deriveFont(Font.BOLD,title.getFont().getSize()+5f));
        var diagnostics="product_version  "+build.product()+"\nghidra_version   "+build.ghidra()+
            "\nbuild_id         "+build.buildId()+"\nsource_revision  "+build.revision()+
            "\nprotocol_version "+build.protocol()+"\nschema_version   "+build.schema()+
            "\nrules            "+build.rules()+"\nprovenance       "+build.sources();
        var info=new JTextArea(diagnostics);
        info.setName("diagnostics");
        info.setEditable(false);
        info.setBorder(BorderFactory.createEmptyBorder(10,10,10,10));
        info.setFont(new Font(Font.MONOSPACED,Font.PLAIN,info.getFont().getSize()));
        var notices=new JTextArea("""
            QEMU 11.1.4  ·  MIT  ·  Copyright (c) 2010 Samsung Electronics.
            licenses/qemu/LICENSE  ·  licenses/qemu/NOTICE.md

            Unicorn 2.1.4  ·  LGPL-2.1-or-later  ·  Copyright (c) 2008 Fabrice Bellard
            licenses/unicorn/COPYING.LESSER  ·  licenses/unicorn/RELINK.md
            The adapted helpers and their static use in rax-worker are covered by LGPL-2.1-or-later.

            See THIRD_PARTY_NOTICES in the extension folder for all credits and source locations.
            """);
        notices.setName("licenseNotices");
        notices.setEditable(false);
        notices.setLineWrap(true);
        notices.setWrapStyleWord(true);
        notices.setBorder(BorderFactory.createEmptyBorder(4,10,4,10));
        notices.setCaretPosition(0);
        var pages=new JTabbedPane(JTabbedPane.LEFT);
        pages.addTab("Build",new JScrollPane(info));
        pages.addTab("Licenses",new JScrollPane(notices));
        add(pages,BorderLayout.CENTER);
        var strip=new JPanel(new BorderLayout(4,4));
        strip.add(title,BorderLayout.CENTER);
        var copy=new JButton("Copy diagnostics");
        copy.setName("copyDiagnostics");
        copy.addActionListener(event->getToolkit().getSystemClipboard().setContents(
            new StringSelection(diagnostics),null));
        strip.add(copy,BorderLayout.EAST);
        add(strip,BorderLayout.NORTH);
    }
}
