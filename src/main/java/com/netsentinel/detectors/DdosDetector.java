package com.netsentinel.detectors;

import com.netsentinel.models.Alert;
import com.netsentinel.models.LogEntry;
import com.netsentinel.models.Severity;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;
import java.util.stream.Collectors;

public class DdosDetector implements ThreatDetector {

    @Override
    public List<Alert> analyze(List<LogEntry> logs) {
        List<Alert> alerts = new ArrayList<>();
        if (logs.isEmpty())
            return alerts;

        // Calculer la moyenne globale de requêtes par seconde
        logs.sort(Comparator.comparing(LogEntry::timestamp));
        LocalDateTime minTime = logs.get(0).timestamp();
        LocalDateTime maxTime = logs.get(logs.size() - 1).timestamp();
        long dureeTotaleSecondes = Duration.between(minTime, maxTime).getSeconds();
        if (dureeTotaleSecondes == 0)
            dureeTotaleSecondes = 1;

        double moyenneReqParSeconde = (double) logs.size() / dureeTotaleSecondes;
        double seuilIp = moyenneReqParSeconde * 10;
        double seuilGlobal = moyenneReqParSeconde * 50;

        // 1. Détection DDoS Ciblé (Par IP)
        Map<String, List<LogEntry>> logsByIp = logs.stream().collect(Collectors.groupingBy(LogEntry::ip));
        for (Map.Entry<String, List<LogEntry>> entry : logsByIp.entrySet()) {
            List<LogEntry> ipLogs = entry.getValue();
            ipLogs.sort(Comparator.comparing(LogEntry::timestamp));

            for (int i = 0; i < ipLogs.size(); i++) {
                int count = 1;
                for (int j = i + 1; j < ipLogs.size(); j++) {
                    if (Duration.between(ipLogs.get(i).timestamp(), ipLogs.get(j).timestamp()).getSeconds() <= 10) {
                        count++;
                    } else {
                        break;
                    }
                }
                double reqParSecFenetre = count / 10.0;
                if (reqParSecFenetre > seuilIp && count > 50) { // Seuil minimal de requêtes pour éviter les faux
                                                                // positifs
                    alerts.add(new Alert(ipLogs.get(i).timestamp(), entry.getKey(), getName(), Severity.HIGH,
                            "Volume anormal (Possible DoS) : " + count + " req/10s"));
                    i += count; // On avance pour ne pas spammer d'alertes dans la même fenêtre
                }
            }
        }

        // 2. Détection DDoS Distribué (Global)
        for (int i = 0; i < logs.size(); i++) {
            int count = 1;
            for (int j = i + 1; j < logs.size(); j++) {
                if (Duration.between(logs.get(i).timestamp(), logs.get(j).timestamp()).getSeconds() <= 10) {
                    count++;
                } else {
                    break;
                }
            }
            double reqParSecGlobal = count / 10.0;
            if (reqParSecGlobal > seuilGlobal && count > 100) {
                alerts.add(new Alert(logs.get(i).timestamp(), "GLOBAL_NETWORK", getName(), Severity.CRITICAL,
                        "DDoS Distribué détecté : " + count + " req/10s"));
                i += count;
            }
        }

        return alerts;
    }

    @Override
    public String getName() {
        return "DDOS";
    }
}