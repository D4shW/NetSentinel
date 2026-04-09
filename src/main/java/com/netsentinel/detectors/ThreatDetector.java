package com.netsentinel.detectors;

import com.netsentinel.models.Alert;
import com.netsentinel.models.LogEntry;
import java.util.List;

public interface ThreatDetector {
    List<Alert> analyze(List<LogEntry> logs);

    String getName();
}