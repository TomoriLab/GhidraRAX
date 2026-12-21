package ghidrarax.presentation.cpu;

import static org.junit.jupiter.api.Assertions.*;
import ghidrarax.application.cpu.CpuImage;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.util.List;
import java.util.Map;
import javax.swing.JComboBox;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import org.junit.jupiter.api.Test;

public final class CpuPanelTest {
    private static void switchMode(Container component) {
        for (Component item:component.getComponents()) {
            if ("mode".equals(item.getName())) {
                ((JComboBox<?>)item).setSelectedIndex(1);
            } else if (item instanceof Container parent) {
                switchMode(parent);
            }
        }
    }
    @Test public void systemModeHasIndependentColorsAndPermissions() throws Exception {
        SwingUtilities.invokeAndWait(()->{
            var original=UIManager.getColor("Panel.background");
            try {
                for (Color theme:List.of(Color.BLACK,Color.WHITE)) {
                    UIManager.put("Panel.background",theme);
                    var panel=new CpuPanel(id->{});
                    assertTrue(panel.form().userMode());
                    switchMode(panel);
                    assertFalse(panel.form().userMode());
                    panel.show("test",new CpuImage(4,List.of(),List.of(new CpuImage.Region(0,8,false,true),
                        new CpuImage.Region(9,2,true,false)),List.of(),Map.of(),false,false,1024),
                        List.of(),"");
                    assertEquals(0,panel.selectedSession());
                }
            } finally {
                UIManager.put("Panel.background",original);
            }
        });
    }
}
