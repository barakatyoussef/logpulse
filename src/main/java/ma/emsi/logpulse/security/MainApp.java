package ma.emsi.logpulse.security;

import ma.emsi.logpulse.db.DatabaseManager;
import ma.emsi.logpulse.io.LogFileManager;
import ma.emsi.logpulse.model.LogEntry;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Point d'entrée complet reliant I/O, JDBC MySQL, Analyse Multi-Threads et Export HTML.
 */
public final class MainApp {
    private static final Object CONSOLE_LOCK = new Object();

    private MainApp() {
    }

    public static void main(String[] args) throws Exception {
        Map<String, String> serverFiles = Map.of(
                "Auth-Service", "auth-service.log",
                "Payment-API", "payment-api.log",
                "Web-Gateway", "web-gateway.log"
        );

        // Total = 1 000 logs générés aléatoirement à chaque exécution
        Map<String, Integer> lineCounts = Map.of(
                "Auth-Service", 400,
                "Payment-API", 350,
                "Web-Gateway", 250
        );

        // 1. Génération parallèle des 1 000 logs (I/O Texte + Threads)
        System.out.println("=== Étape 1 : Génération parallèle de 1 000 logs ===");
        LogFileManager.generateLogsParallel(serverFiles, lineCounts);

        DatabaseManager db = new DatabaseManager();
        try {
            // Nettoyage des anciennes données pour garder exactement 1 000 logs frais en base
            db.resetLogsAndAlerts();

            // 2. Lecture NIO (Files.lines) + Insertion Batch dans MySQL
            System.out.println("\n=== Étape 2 : Ingestion NIO & Batch Insert MySQL ===");
            int authServerId = db.getOrCreateServer("Auth-Service", "192.168.1.100", "PRODUCTION");
            int paymentServerId = db.getOrCreateServer("Payment-API", "192.168.1.101", "PRODUCTION");
            int gatewayServerId = db.getOrCreateServer("Web-Gateway", "192.168.1.102", "STAGING");

            db.insertLogsBatch(LogFileManager.loadLogsFromFile("auth-service.log", authServerId));
            db.insertLogsBatch(LogFileManager.loadLogsFromFile("payment-api.log", paymentServerId));
            db.insertLogsBatch(LogFileManager.loadLogsFromFile("web-gateway.log", gatewayServerId));

            // 3. Chargement depuis MySQL (récupération des vrais IDs générés en base)
            List<LogEntry> authLogs = db.loadLogsByServer(authServerId);
            List<LogEntry> paymentLogs = db.loadLogsByServer(paymentServerId);
            List<LogEntry> gatewayLogs = db.loadLogsByServer(gatewayServerId);

            List<LogEntry> allLogs = new ArrayList<>();
            allLogs.addAll(authLogs);
            allLogs.addAll(paymentLogs);
            allLogs.addAll(gatewayLogs);

            // 4. Analyse globale + Multi-Threads avec le moteur LogAnalyzer
            LogAnalyzer analyzer = new LogAnalyzer();
            LogAnalyzer.AnalysisResult fullAudit = analyzer.analyze(allLogs);
            analyzer.printReport("Audit global (1 000 logs MySQL)", fullAudit);

            List<LogEntry> errorLogs = allLogs.stream()
                    .filter(log -> log.getStatusCode() >= 400)
                    .toList();

            Thread[] analysisThreads = {
                    createAnalysisThread("analyse-auth-service", authLogs, analyzer),
                    createAnalysisThread("analyse-payment-api", paymentLogs, analyzer),
                    createAnalysisThread("analyse-erreurs-http", errorLogs, analyzer)
            };

            for (Thread thread : analysisThreads) {
                thread.start();
            }
            for (Thread thread : analysisThreads) {
                thread.join();
            }

            // 5. Persistance des alertes (security_alerts) et rapports (audit_reports) dans MySQL
            System.out.println("\n=== Étape 3 : Sauvegarde des alertes et rapports d'audit en BD ===");
            for (LogEntry suspect : fullAudit.suspiciousEvents()) {
                String ruleCode = switch (suspect.getStatusCode()) {
                    case 401 -> "BRUTE_FORCE";
                    case 403 -> "ADMIN_PROBE";
                    default -> "SLOW_RESPONSE";
                };
                String msg = String.format("IP %s -> %s (HTTP %d | %dms)",
                        suspect.getIp(), suspect.getEndpoint(), suspect.getStatusCode(), suspect.getResponseTimeMs());
                db.saveSecurityAlert(suspect.getId(), ruleCode, msg);
            }

            saveServerReport(db, analyzer, authServerId, authLogs);
            saveServerReport(db, analyzer, paymentServerId, paymentLogs);
            saveServerReport(db, analyzer, gatewayServerId, gatewayLogs);

            // 6. Snapshot binaire (Serializable) + Export Dashboard HTML (Chart.js)
            System.out.println("\n=== Étape 4 : Snapshot Binaire & Dashboard HTML ===");
            String snapshotSummary = String.format("Audit LogPulse | Total=%d | Suspects=%d | Latence Moy=%.2f ms",
                    fullAudit.analyzedLogs().size(),
                    fullAudit.suspiciousEvents().size(),
                    fullAudit.responseTimeStats().getAverage());
            LogFileManager.saveSnapshot(snapshotSummary, "audit-snapshot.dat");
            System.out.println("Snapshot relu : " + LogFileManager.readSnapshot("audit-snapshot.dat"));

            Map<Integer, Long> statusCounts = allLogs.stream()
                    .collect(Collectors.groupingBy(LogEntry::getStatusCode, Collectors.counting()));

            Map<String, Long> topIps = allLogs.stream()
                    .collect(Collectors.groupingBy(LogEntry::getIp, Collectors.counting()))
                    .entrySet().stream()
                    .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                    .limit(5)
                    .collect(Collectors.toMap(
                            Map.Entry::getKey,
                            Map.Entry::getValue,
                            (a, b) -> a,
                            LinkedHashMap::new
                    ));

            LogFileManager.exportHtmlDashboard(
                    "Cluster Global (Auth + Payment + Gateway)",
                    allLogs.size(),
                    fullAudit.responseTimeStats().getAverage(),
                    statusCounts,
                    topIps,
                    fullAudit.suspiciousEvents(),
                    "dashboard.html"
            );

        } finally {
            db.close();
        }
    }

    private static void saveServerReport(
            DatabaseManager db,
            LogAnalyzer analyzer,
            int serverId,
            List<LogEntry> logs) throws Exception {
        LogAnalyzer.AnalysisResult res = analyzer.analyze(logs);
        db.saveAuditReport(
                serverId,
                logs.size(),
                res.suspiciousEvents().size(),
                res.responseTimeStats().getAverage()
        );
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
}