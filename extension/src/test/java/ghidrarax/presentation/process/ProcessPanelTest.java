package ghidrarax.presentation.process;

import static org.junit.jupiter.api.Assertions.*;

import ghidrarax.application.process.GuestOptions;
import java.awt.Color;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import org.junit.jupiter.api.Test;

public final class ProcessPanelTest {
    @Test public void settingsRoundTripUnderTheDarkTheme() throws Exception {
        SwingUtilities.invokeAndWait(()->{
            Color theme=UIManager.getColor("Panel.background");
            try {
                UIManager.put("Panel.background",Color.BLACK);
                var panel=new ProcessPanel(ignored->{});
                var settings=new GuestOptions("0 /app","hello","LANG=C","input",-1);
                panel.edit(settings);
                assertEquals(settings,panel.settings());
                panel.clear();
                assertEquals(0,panel.selectedId());
            } finally {
                UIManager.put("Panel.background",theme);
            }
        });
    }
}
