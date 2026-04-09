package com.netsentinel.models;

import java.time.LocalDateTime;

public record LogEntry(String ip, LocalDateTime timestamp, String method, String url,
                String protocol, int status, long size, String referer, String userAgent) {
}