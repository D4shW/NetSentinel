package com.netsentinel.reports;

import com.netsentinel.models.Alert;
import com.netsentinel.models.Severity;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.stream.Collectors;

public class ReportGenerator {

    public static void generateReportAndRules(List<Alert> rawAlerts) {
        // Corrélation (inchangé)
        Map<String, List<Alert>> alertsByIp = rawAlerts.stream().collect(Collectors.groupingBy(Alert::ip));
        List<Alert> correlatedAlerts = new ArrayList<>();
        Set<String> blockList = new HashSet<>();

        for (Map.Entry<String, List<Alert>> entry : alertsByIp.entrySet()) {
            String ip = entry.getKey();
            List<Alert> ipAlerts = entry.getValue();

            long distinctDetectors = ipAlerts.stream().map(Alert::detectorName).distinct().count();

            for (Alert a : ipAlerts) {
                Severity finalSeverity = a.severity();
                if (distinctDetectors >= 3) {
                    finalSeverity = Severity.CRITICAL;
                } else if (distinctDetectors == 2 && finalSeverity != Severity.CRITICAL) {
                    finalSeverity = Severity.HIGH;
                }

                correlatedAlerts.add(new Alert(a.timestamp(), a.ip(), a.detectorName(), finalSeverity, a.message()));

                if (finalSeverity == Severity.HIGH || finalSeverity == Severity.CRITICAL) {
                    if (!ip.equals("GLOBAL_NETWORK")) {
                        blockList.add(ip);
                    }
                }
            }
        }

        // Écriture du rapport avec UTF-8 --- CORRECTION ICI ---
        try (PrintWriter writer = new PrintWriter(new FileWriter("rapport_securite.txt", StandardCharsets.UTF_8))) {
            writer.println("=== RAPPORT DE SECURITE NETSENTINEL ===");
            writer.println("Total Alertes: " + correlatedAlerts.size());
            writer.println("\n--- IPs à Bloquer (HIGH / CRITICAL) ---");
            blockList.forEach(writer::println);
            writer.println("\n--- Détail par IP ---");
            for (String ip : alertsByIp.keySet()) {
                writer.println("\nIP: " + ip);
                correlatedAlerts.stream().filter(a -> a.ip().equals(ip))
                        .forEach(a -> writer
                                .println("  [" + a.severity() + "] " + a.detectorName() + " - " + a.message()));
            }
        } catch (Exception e) {
            e.printStackTrace();
        }

        // Génération règles iptables avec UTF-8 --- CORRECTION ICI ---
        try (PrintWriter writer = new PrintWriter(new FileWriter("iptables_rules.sh", StandardCharsets.UTF_8))) {
            writer.println("#!/bin/bash");
            for (String ip : blockList) {
                writer.println("iptables -A INPUT -s " + ip + " -j DROP");
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}