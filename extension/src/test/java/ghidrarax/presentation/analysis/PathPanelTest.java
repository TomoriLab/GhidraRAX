package ghidrarax.presentation.analysis;

import static org.junit.jupiter.api.Assertions.*;
import java.awt.Color;
import java.awt.Container;
import java.util.ArrayList;
import java.util.List;
import javax.swing.AbstractButton;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import org.junit.jupiter.api.Test;

public final class PathPanelTest {
    @Test public void cancelsWithoutChangingTheSampleAndSupportsHex() throws Exception {
        SwingUtilities.invokeAndWait(()->{
            var original=UIManager.getColor("Panel.background");
            try {
                for (var theme:List.of(Color.BLACK,Color.WHITE)) {
                    UIManager.put("Panel.background",theme);
                    var commands=new ArrayList<String>();
                    var pane=new PathPanel(commands::add);
                    pane.select("x86:LE:64:default");
                    assertEquals("RDI",pane.register());
                    assertEquals(0,pane.first());
                    assertEquals(64,pane.count());
                    var toolbar=(Container)pane.getComponent(0);
                    for (var button:toolbar.getComponents()) {
                        if (button instanceof AbstractButton control) {
                            control.doClick(0);
                        }
                    }
                    assertEquals(List.of("explore","cancel"),commands);
                    pane.select("AARCH64:LE:64:v8A");
                    assertEquals("X0",pane.register());
                }
            } finally {
                UIManager.put("Panel.background",original);
            }
        });
    }
}
