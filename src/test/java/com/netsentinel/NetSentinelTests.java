package com.netsentinel;

import com.netsentinel.core.WhitelistManager;
import com.netsentinel.detectors.SqlInjectionDetector;
import com.netsentinel.models.Alert;
import com.netsentinel.models.LogEntry;
import org.junit.jupiter.api.Test;
import java.time.LocalDateTime;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

public class NetSentinelTests {

    @Test
    public void testSqlInjectionDetection() {
        LogEntry badLog = new LogEntry("10.0.0.1", LocalDateTime.now(), "GET", "/search?q=' OR 1=1", "HTTP/1.1", 200, 0,
                "-", "-");
        SqlInjectionDetector detector = new SqlInjectionDetector();
        List<Alert> alerts = detector.analyze(List.of(badLog));

        assertFalse(alerts.isEmpty(), "L'alerte aurait dû être déclenchée");
        assertEquals("SQL_INJECTION", alerts.get(0).detectorName());
    }

    @Test
    public void testWhitelist() throws Exception {
        // Test du comportement avec un fichier qui n'existe pas
        WhitelistManager wm = new WhitelistManager("chemin_factice_non_existant.txt");
        assertFalse(wm.isWhitelisted("127.0.0.1"), "L'IP ne doit pas être whitelistée si le fichier est vide/absent");
    }
}