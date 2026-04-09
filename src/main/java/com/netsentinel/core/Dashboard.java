package com.netsentinel.core;

import com.netsentinel.models.LogEntry;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class Dashboard {

        public static void afficherStatistiques(List<LogEntry> logs) {
                if (logs.isEmpty()) {
                        System.out.println("Aucun log à afficher dans le dashboard.");
                        return;
                }

                System.out.println("\n============= DASHBOARD NETSENTINEL =============");
                System.out.println("1. Nombre total de requetes parsees : " + logs.size());

                System.out.println("\n2. Top 10 des IPs les plus actives :");
                getTopN(logs.stream().collect(Collectors.groupingBy(LogEntry::ip, Collectors.counting())), 10)
                                .forEach(e -> System.out
                                                .println("   " + e.getKey() + " : " + e.getValue() + " requetes"));

                System.out.println("\n3. Distribution des codes HTTP :");
                logs.stream().collect(Collectors.groupingBy(LogEntry::status, Collectors.counting()))
                                .forEach((k, v) -> System.out.println("   Code " + k + " : " + v));

                System.out.println("\n4. Top 10 des URLs les plus accedees :");
                getTopN(logs.stream().collect(Collectors.groupingBy(LogEntry::url, Collectors.counting())), 10)
                                .forEach(e -> System.out.println("   " + e.getKey() + " : " + e.getValue() + " acces"));

                System.out.println("\n5. Top 5 des User-Agents :");
                getTopN(logs.stream().collect(Collectors.groupingBy(LogEntry::userAgent, Collectors.counting())), 5)
                                .forEach(e -> System.out.println("   " + e.getKey() + " : " + e.getValue() + " fois"));
                System.out.println("=================================================\n");
        }

        private static <K> List<Map.Entry<K, Long>> getTopN(Map<K, Long> map, int n) {
                return map.entrySet().stream()
                                .sorted(Map.Entry.<K, Long>comparingByValue().reversed())
                                .limit(n)
                                .collect(Collectors.toList());
        }
}