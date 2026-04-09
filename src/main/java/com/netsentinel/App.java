package com.netsentinel;

import com.netsentinel.core.*;
import com.netsentinel.detectors.*;
import com.netsentinel.models.*;
import com.netsentinel.reports.ReportGenerator;

import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public class App {
    public static void main(String[] args) {
        // --- LA CORRECTION EST ICI ---
        // Force la console Java à utiliser l'UTF-8 pour l'affichage (corrige les
        // accents sur Windows)
        System.setOut(new PrintStream(System.out, true, StandardCharsets.UTF_8));

        System.out.println("Lancement de NetSentinel...");

        // Parsing des logs
        List<LogEntry> logs = LogParser.parseFile("access_log_attack.txt");

        // Affichage du Dashboard
        Dashboard.afficherStatistiques(logs);

        // Gestion Whitelist
        WhitelistManager whitelist = new WhitelistManager("whitelist.txt");
        logs.removeIf(log -> whitelist.isWhitelisted(log.ip()));

        // Initialisation de tous les détecteurs
        List<ThreatDetector> detectors = List.of(
                new SqlInjectionDetector(),
                new BruteForceDetector(),
                new ScanDetector(),
                new DdosDetector());

        List<Alert> allAlerts = new ArrayList<>();
        for (ThreatDetector detector : detectors) {
            allAlerts.addAll(detector.analyze(logs));
        }

        // Génération des rapports et règles iptables
        ReportGenerator.generateReportAndRules(allAlerts);
        System.out.println("Analyse terminee. Fichiers generes : rapport_securite.txt & iptables_rules.sh");
    }
}