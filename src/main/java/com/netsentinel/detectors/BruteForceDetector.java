package com.netsentinel.detectors;

import com.netsentinel.models.Alert;
import com.netsentinel.models.LogEntry;
import com.netsentinel.models.Severity;
import java.time.Duration;
import java.util.*;
import java.util.stream.Collectors;

public class BruteForceDetector implements ThreatDetector {
    @Override
    public List<Alert> analyze(List<LogEntry> logs) {
        List<Alert> alerts = new ArrayList<>();

        // Grouper par IP
        Map<String, List<LogEntry>> logsByIp = logs.stream()
                .filter(l -> l.status() == 401 || l.status() == 403)
                .collect(Collectors.groupingBy(LogEntry::ip));

        for (Map.Entry<String, List<LogEntry>> entry : logsByIp.entrySet()) {
            List<LogEntry> ipLogs = entry.getValue();
            ipLogs.sort(Comparator.comparing(LogEntry::timestamp));

            // Logique de fenêtre glissante de 5 minutes
            for (int i = 0; i < ipLogs.size(); i++) {
                int count = 1;
                for (int j = i + 1; j < ipLogs.size(); j++) {
                    if (Duration.between(ipLogs.get(i).timestamp(), ipLogs.get(j).timestamp()).toMinutes() <= 5) {
                        count++;
                    } else {
                        break;
                    }
                }

                if (count > 50) {
                    alerts.add(new Alert(ipLogs.get(i).timestamp(), entry.getKey(), getName(), Severity.HIGH,
                            "Brute-force massif (" + count + " tentatives)"));
                    i += count; // Sauter la fenêtre traitée
                } else if (count > 10) {
                    alerts.add(new Alert(ipLogs.get(i).timestamp(), entry.getKey(), getName(), Severity.MEDIUM,
                            "Brute-force suspect (" + count + " tentatives)"));
                    i += count;
                }
            }
        }
        return alerts;
    }

    @Override
    public String getName() {
        return "BRUTE_FORCE";
    }
}