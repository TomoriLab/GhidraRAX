package ghidrarax.presentation.about;

import static org.junit.jupiter.api.Assertions.*;

import ghidrarax.application.records.Recording.Build;
import java.awt.Component;
import java.awt.Container;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JLabel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;

public final class AboutPanelTest {
    private void collect(Container parent,List<String> text) {
        for (Component child:parent.getComponents()) {
            if (child instanceof JLabel label && label.getText()!=null) {
                text.add(label.getText());
            }
            if (child instanceof JTextArea body) {
                text.add(body.getText());
            }
            if (child instanceof Container nested) {
                collect(nested,text);
            }
        }
    }

    private void layout(Container parent) {
        parent.doLayout();
        for (var child:parent.getComponents()) {
            if (child instanceof Container nested) {
                layout(nested);
            }
        }
    }

    @Test public void bottomDockShowsBothNoticesAndAnUncroppedEmblem() throws Exception {
        SwingUtilities.invokeAndWait(()->{
            var build=new Build("0.1.0-dev","local","revision","12.2",1,1,"rules","provenance");
            for (int width:List.of(720,1280)) {
                var panel=new AboutPanel(build);
                panel.setSize(width,166);
                var pages=(javax.swing.JTabbedPane) java.util.Arrays.stream(panel.getComponents())
                    .filter(javax.swing.JTabbedPane.class::isInstance).findFirst().orElseThrow();
                pages.setSelectedIndex(pages.indexOfTab("Licenses"));
                layout(panel);
                var area=((JScrollPane)pages.getSelectedComponent()).getViewport();
                var text=(JTextArea)area.getView();
                assertTrue(area.getHeight()>=text.getFontMetrics(text.getFont()).getHeight()*6,
                    "notices hidden in the default dock");
                var emblem=(JLabel)java.util.Arrays.stream(panel.getComponents())
                    .filter(child->child instanceof JLabel label && label.getIcon()!=null)
                    .findFirst().orElseThrow();
                assertTrue(emblem.getHeight()>=emblem.getIcon().getIconHeight(),"emblem cropped");
            }
        });
    }

    @Test public void bothWorkerPortsAreIdentifiedSeparatelyFromBuildDiagnostics() throws Exception {
        SwingUtilities.invokeAndWait(()->{
            var build=new Build("0.1.0-dev","local","revision","12.2",1,1,"rules","provenance");
            var lines=new ArrayList<String>();
            collect(new AboutPanel(build),lines);
            var display=String.join("\n",lines);
            for (var required:List.of("QEMU","Samsung Electronics","licenses/qemu/LICENSE",
                    "Unicorn","Fabrice Bellard","LGPL-2.1-or-later","licenses/unicorn/COPYING.LESSER",
                    "rax-worker","THIRD_PARTY_NOTICES")) {
                assertTrue(display.contains(required),"Missing About notice "+required);
            }
            var diagnostics=lines.stream().filter(s->s.contains("build_id")).findFirst().orElseThrow();
            assertFalse(diagnostics.contains("QEMU"));
            assertFalse(diagnostics.contains("Unicorn"));
        });
    }
}
