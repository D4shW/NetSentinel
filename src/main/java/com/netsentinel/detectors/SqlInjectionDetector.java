package com.netsentinel.detectors;

import com.netsentinel.models.Alert;
import com.netsentinel.models.LogEntry;
import com.netsentinel.models.Severity;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

public class SqlInjectionDetector implements ThreatDetector {
    // Patterns SQLi basiques
    private static final Pattern SQLI_PATTERN = Pattern
            .compile("(?i)(.*)(UNION|SELECT|INSERT|UPDATE|DELETE|DROP|--|' OR 1=1).*");

    @Override
    public List<Alert> analyze(List<LogEntry> logs) {
        List<Alert> alerts = new ArrayList<>();
        for (LogEntry log : logs) {
            if (SQLI_PATTERN.matcher(log.url()).matches()) {
                alerts.add(new Alert(log.timestamp(), log.ip(), getName(), Severity.HIGH,
                        "Tentative SQLi détectée: " + log.url()));
            }
        }
        return alerts;
    }

    @Override
    public String getName() {
        return "SQL_INJECTION";
    }
}