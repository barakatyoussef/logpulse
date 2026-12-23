package ma.emsi.logpulse.security;

import ma.emsi.logpulse.model.LogEntry;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Point d'entrée de démonstration de l'analyseur de journaux de sécurité.
 */
public final class MainApp {
    private static final Object CONSOLE_LOCK = new Object();

    private MainApp() {
    }

    public static void main(String[] args) throws InterruptedException {
        List<LogEntry> logs = createTestLogs();
        LogAnalyzer analyzer = new LogAnalyzer();

        LogAnalyzer.AnalysisResult fullAudit = analyzer.analyze(logs);
        analyzer.printReport("Audit global", fullAudit);

        List<LogEntry> serverOneLogs = logs.stream()
                .filter(log -> log.getServerId() == 1)
                .toList();
        List<LogEntry> serverTwoLogs = logs.stream()
                .filter(log -> log.getServerId() == 2)
                .toList();
        List<LogEntry> errorLogs = logs.stream()
                .filter(log -> log.getStatusCode() >= 400)
                .toList();

        Thread[] analysisThreads = {
                createAnalysisThread("analyse-serveur-1", serverOneLogs, analyzer),
                createAnalysisThread("analyse-serveur-2", serverTwoLogs, analyzer),
                createAnalysisThread("analyse-erreurs-http", errorLogs, analyzer)
        };

        for (Thread thread : analysisThreads) {
            thread.start();
        }
        for (Thread thread : analysisThreads) {
            thread.join();
        }

        System.out.println();
        System.out.println("=== Résumé final de l'audit de sécurité ===");
        System.out.printf("Journaux analysés : %d%n", fullAudit.analyzedLogs().size());
        System.out.printf("Événements suspects : %d%n", fullAudit.suspiciousEvents().size());
        System.out.printf("Anomalies de latence : %d%n", fullAudit.anomalies().size());
        System.out.printf("Alertes émises : %d%n", fullAudit.alerts().size());
        System.out.println("Toutes les analyses parallèles sont terminées.");
    }

    private static Thread createAnalysisThread(
            String threadName,
            List<LogEntry> logs,
            LogAnalyzer analyzer) {
        Runnable task = () -> {
            LogAnalyzer.AnalysisResult result = analyzer.analyze(logs);
            synchronized (CONSOLE_LOCK) {
                String thread = Thread.currentThread().getName();
                System.out.printf("%n[Thread %s] Analyse terminée : %d journal(aux), "
                                + "%d suspect(s), %d anomalie(s).%n",
                        thread,
                        result.analyzedLogs().size(),
                        result.suspiciousEvents().size(),
                        result.anomalies().size());
                result.alerts().forEach(alert ->
                        System.out.println("[Thread " + thread + "] Alerte : " + alert));
                if (result.alerts().isEmpty()) {
                    System.out.println("[Thread " + thread + "] Aucune alerte.");
                }
            }
        };
        return new Thread(task, threadName);
    }

    private static List<LogEntry> createTestLogs() {
        return List.of(
                log(1, 1, "10.0.0.10", "/api/login", 200, 120, 9, 0),
                log(2, 1, "10.0.0.23", "/api/login", 401, 95, 9, 1),
                log(3, 1, "10.0.0.23", "/api/login", 401, 110, 9, 2),
                log(4, 1, "10.0.0.23", "/admin", 403, 130, 9, 3),
                log(5, 2, "203.0.113.45", "/admin", 403, 90, 9, 4),
                log(6, 2, "10.0.0.12", "/api/orders", 200, 240, 9, 5),
                log(7, 2, "10.0.0.17", "/api/reports", 500, 3_200, 9, 6),
                log(8, 2, "10.0.0.18", "/api/search", 200, 2_100, 9, 7),
                log(9, 1, "10.0.0.19", "/api/login", 200, 180, 9, 8),
                log(10, 1, "10.0.0.10", "/api/orders", 200, 460, 9, 9));
    }

    private static LogEntry log(
            int id,
            int serverId,
            String ip,
            String endpoint,
            int statusCode,
            long responseTimeMs,
            int hour,
            int minute) {
        return LogEntry.builder()
                .id(id)
                .serverId(serverId)
                .ip(ip)
                .endpoint(endpoint)
                .statusCode(statusCode)
                .responseTimeMs(responseTimeMs)
                .loggedAt(LocalDateTime.of(2026, 12, 23, hour, minute))
                .build();
    }
}
