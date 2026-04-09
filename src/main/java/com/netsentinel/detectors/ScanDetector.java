package com.netsentinel.detectors;

import com.netsentinel.models.Alert;
import com.netsentinel.models.LogEntry;
import com.netsentinel.models.Severity;
import java.time.LocalDateTime;
import java.util.*;
import java.util.regex.Pattern;

public class ScanDetector implements ThreatDetector {
    private static final List<String> PATHS_SUSPECTS = Arrays.asList(
            "/admin", "/wp-login.php", "/.env", "/phpmyadmin", "/config.yml", "/.git/config", "/backup.sql");
    private static final Pattern USER_AGENTS_SUSPECTS = Pattern.compile("(?i)(sqlmap|nikto|nmap|dirbuster|gobuster)");

    @Override
    public List<Alert> analyze(List<LogEntry> logs) {
        List<Alert> alerts = new ArrayList<>();
        Map<String, Set<String>> missingUrlsByIp = new HashMap<>();

        for (LogEntry log : logs) {
            // 1. Accès à des chemins sensibles
            if (PATHS_SUSPECTS.stream().anyMatch(path -> log.url().contains(path))) {
                alerts.add(new Alert(log.timestamp(), log.ip(), getName(), Severity.MEDIUM,
                        "Recherche de chemin sensible : " + log.url()));
            }

            // 2. User-Agent correspondant à un outil de scan
            if (USER_AGENTS_SUSPECTS.matcher(log.userAgent()).find()) {
                alerts.add(new Alert(log.timestamp(), log.ip(), getName(), Severity.HIGH,
                        "Outil de scan détecté : " + log.userAgent()));
            }

            // 3. Scan de répertoires (Garder une trace des 404 par IP)
            if (log.status() == 404) {
                missingUrlsByIp.computeIfAbsent(log.ip(), k -> new HashSet<>()).add(log.url());
            }
        }

        // Évaluer le scan de répertoires (Plus de 20 URLs différentes en 404)
        for (Map.Entry<String, Set<String>> entry : missingUrlsByIp.entrySet()) {
            if (entry.getValue().size() > 20) {
                alerts.add(new Alert(LocalDateTime.now(), entry.getKey(), getName(), Severity.HIGH,
                        "Scan de répertoires massif (" + entry.getValue().size() + " erreurs 404)"));
            }
        }

        return alerts;
    }

    @Override
    public String getName() {
        return "SCAN_VULNERABILITE";
    }
}