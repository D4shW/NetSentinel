package com.netsentinel.models;

import java.time.LocalDateTime;

public record Alert(LocalDateTime timestamp, String ip, String detectorName, Severity severity, String message) {
}