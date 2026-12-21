package ghidrarax.presentation.edit;

import static ghidrarax.application.edit.Review.*;
import static org.junit.jupiter.api.Assertions.*;

import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import javax.swing.AbstractButton;
import javax.swing.JLabel;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.text.JTextComponent;
import org.junit.jupiter.api.Test;

public final class ChangePanelTest {
    private static Component find(Container parent,String name) {
        for (var item:parent.getComponents()) {
            if (name.equals(item.getName())) {
                return item;
            }
            if (item instanceof Container child) {
                var result=find(child,name);
                if (result!=null) {
                    return result;
                }
            }
        }
        return null;
    }

    private static AbstractButton control(ChangePanel panel,String id) {
        return (AbstractButton)find(panel,id);
    }

    @Test public void rechecksTheEvidenceAfterPreviewInBothThemes() throws Exception {
        SwingUtilities.invokeAndWait(()->{
            var proof=new Source(Kind.DERIVED,1,3,4,4096,"b012","mov.al",List.of("stub"),true,true);
            var current=new Baseline("id",3,"ram",4096,"name","existing","int",proof);
            Color before=UIManager.getColor("Panel.background");
            try {
                for (Color color:List.of(Color.BLACK,Color.WHITE)) {
                    UIManager.put("Panel.background",color);
                    var panel=new ChangePanel();
                    control(panel,"preview").doClick(0);
                    assertFalse(control(panel,"approve").isEnabled());
                    var reads=new AtomicInteger();
                    panel.open(()->{
                        if (reads.incrementAndGet()==2) {
                            throw new IllegalArgumentException("Stale");
                        }
                        return current;
                    },ignored->{throw new AssertionError("expired edit");});
                    control(panel,"preview").doClick(0);
                    assertFalse(control(panel,"approve").isEnabled());
                    ((JTextComponent)find(panel,"proposalNAME")).setText("candidate");
                    control(panel,"preview").doClick(0);
                    assertFalse(control(panel,"selectNAME").isSelected());
                    assertFalse(control(panel,"ackNAME").isSelected());
                    control(panel,"selectNAME").doClick(0);
                    control(panel,"approve").doClick(0);
                    assertTrue(((JLabel)find(panel,"reviewStatus")).getText().contains("expired"));
                    control(panel,"preview").doClick(0);
                    control(panel,"selectNAME").doClick(0);
                    control(panel,"approve").doClick(0);
                    assertTrue(((JLabel)find(panel,"reviewStatus")).getText().contains("Choose"));
                    panel.clear("closed");
                }
            } finally {
                UIManager.put("Panel.background",before);
            }
        });
    }
}
