package com.netsentinel.core;

import com.netsentinel.models.LogEntry;
import java.io.BufferedReader;
import java.io.FileReader;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class LogParser {
    // Regex pour Apache Combined Log
    private static final String LOG_PATTERN = "^(\\S+) \\S+ \\S+ \\[([\\w:/]+\\s[+\\-]\\d{4})\\] \"([A-Z]+) (\\S+) ([^\"]+)\" (\\d{3}) (\\d+|-) \"([^\"]*)\" \"([^\"]*)\"";
    private static final Pattern pattern = Pattern.compile(LOG_PATTERN);
    private static final DateTimeFormatter formatter = DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss Z",
            Locale.ENGLISH);

    public static List<LogEntry> parseFile(String filePath) {
        List<LogEntry> entries = new ArrayList<>();
        try (BufferedReader br = new BufferedReader(new FileReader(filePath))) {
            String line;
            while ((line = br.readLine()) != null) {
                Matcher matcher = pattern.matcher(line);
                if (matcher.matches()) {
                    String ip = matcher.group(1);
                    LocalDateTime timestamp = LocalDateTime.parse(matcher.group(2), formatter);
                    String method = matcher.group(3);
                    String url = matcher.group(4);
                    String protocol = matcher.group(5);
                    int status = Integer.parseInt(matcher.group(6));
                    long size = matcher.group(7).equals("-") ? 0 : Long.parseLong(matcher.group(7));
                    String referer = matcher.group(8);
                    String userAgent = matcher.group(9);

                    entries.add(new LogEntry(ip, timestamp, method, url, protocol, status, size, referer, userAgent));
                }
            }
        } catch (Exception e) {
            System.err.println("Erreur de parsing (Fichier manquant ou illisible) : " + e.getMessage());
        }
        return entries;
    }
}