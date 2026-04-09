package com.netsentinel.core;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashSet;
import java.util.Set;

public class WhitelistManager {
    private final Set<String> whitelistedIps = new HashSet<>();

    public WhitelistManager(String filePath) {
        try {
            whitelistedIps.addAll(Files.readAllLines(Paths.get(filePath)));
        } catch (Exception e) {
            System.out.println("Info: Fichier whitelist.txt non trouvé ou vide.");
        }
    }

    public boolean isWhitelisted(String ip) {
        return whitelistedIps.contains(ip);
    }
}