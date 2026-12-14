package ma.emsi.logpulse.io;

import ma.emsi.logpulse.model.LogEntry;

import java.awt.Desktop;
import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;

public class LogFileManager {

    private static final Random RANDOM = new Random();
    private static final List<String> NORMAL_IPS = List.of("192.168.1.10", "192.168.1.24", "10.0.0.5", "172.16.0.8");
    private static final String ATTACKER_IP = "192.168.1.99";
    private static final List<String> ENDPOINTS = List.of("/home", "/products", "/api/users", "/checkout", "/login", "/admin");

    // 1. Ecriture texte bufferisée (BufferedWriter) + Supplier
    public static void generateServerLog(String serverName, String outputFilePath, int lineCount) {
        Supplier<String> lineSupplier = () -> {
            boolean isAttack = RANDOM.nextInt(100) < 15;
            if (isAttack) {
                String endpoint = RANDOM.nextBoolean() ? "/login" : "/admin";
                int status = endpoint.equals("/login") ? 401 : 403;
                return String.format("%s;%s;%d;%d", ATTACKER_IP, endpoint, status, 40 + RANDOM.nextInt(90));
            }
            String ip = NORMAL_IPS.get(RANDOM.nextInt(NORMAL_IPS.size()));
            String endpoint = ENDPOINTS.get(RANDOM.nextInt(ENDPOINTS.size()));
            int chance = RANDOM.nextInt(20);
            int status = (chance == 0) ? 500 : (chance < 3 ? 404 : 200);
            long latency = (status == 500) ? 1800 + RANDOM.nextInt(1000) : 80 + RANDOM.nextInt(350);
            return String.format("%s;%s;%d;%d", ip, endpoint, status, latency);
        };

        try (BufferedWriter writer = new BufferedWriter(new FileWriter(outputFilePath))) {
            for (int i = 0; i < lineCount; i++) {
                writer.write(lineSupplier.get());
                writer.newLine();
            }
            System.out.println("[" + Thread.currentThread().getName() + "] Log généré : " + serverName + " -> " + outputFilePath);
        } catch (IOException e) {
            System.err.println("Erreur d'écriture : " + e.getMessage());
        }
    }

    // 2. Lecture NIO Stream (Files.lines) -> LogEntry.Builder
    public static List<LogEntry> loadLogsFromFile(String filePath, int serverId) throws IOException {
        try (Stream<String> lines = Files.lines(Path.of(filePath))) {
            return lines
                    .filter(line -> !line.isBlank())
                    .map(line -> line.split(";"))
                    .filter(parts -> parts.length == 4)
                    .map(parts -> LogEntry.builder()
                            .serverId(serverId)
                            .ip(parts[0].trim())
                            .endpoint(parts[1].trim())
                            .statusCode(Integer.parseInt(parts[2].trim()))
                            .responseTimeMs(Long.parseLong(parts[3].trim()))
                            .build())
                    .collect(Collectors.toList());
        }
    }

    // 3. I/O Binaire : sauvegarde et lecture d'un snapshot sérialisé (Serializable)
    public static <T extends Serializable> void saveSnapshot(T data, String filePath) throws IOException {
        try (ObjectOutputStream oos = new ObjectOutputStream(new FileOutputStream(filePath))) {
            oos.writeObject(data);
        }
    }

    @SuppressWarnings("unchecked")
    public static <T extends Serializable> T readSnapshot(String filePath) throws IOException, ClassNotFoundException {
        try (ObjectInputStream ois = new ObjectInputStream(new FileInputStream(filePath))) {
            return (T) ois.readObject();
        }
    }

    // 4. Export Dashboard HTML
    public static void exportHtmlDashboard(String serverName, int totalLogs, double avgLatency, Map<Integer, Long> statusCounts,
                                           Map<String, Long> topIps, List<LogEntry> suspiciousLogs,
                                           String outputHtmlPath) throws IOException {
        String statusLabels = statusCounts.keySet().stream().map(s -> "\"HTTP " + s + "\"").collect(Collectors.joining(","));
        String statusValues = statusCounts.values().stream().map(String::valueOf).collect(Collectors.joining(","));
        String ipLabels = topIps.keySet().stream().map(ip -> "\"" + ip + "\"").collect(Collectors.joining(","));
        String ipValues = topIps.values().stream().map(String::valueOf).collect(Collectors.joining(","));

        String alertsRows = suspiciousLogs.stream()
                .limit(15)
                .map(log -> String.format(
                        "<tr class='border-b'><td class='p-3 font-mono text-sm text-red-700'>%s</td><td class='p-3 font-mono text-sm'>%s</td><td class='p-3 font-bold'>%d</td><td class='p-3 text-sm'>%d ms</td></tr>",
                        log.getIp(), log.getEndpoint(), log.getStatusCode(), log.getResponseTimeMs()))
                .collect(Collectors.joining("\n"));

        String html = """
                <!DOCTYPE html>
                <html lang="fr">
                <head>
                    <meta charset="UTF-8">
                    <title>LogPulse - %s</title>
                    <script src="https://cdn.tailwindcss.com"></script>
                    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
                </head>
                <body class="bg-slate-900 text-slate-100 min-h-screen p-8">
                    <div class="max-w-6xl mx-auto">
                        <h1 class="text-3xl font-bold text-emerald-400 mb-2">LogPulse Analytics</h1>
                        <p class="text-slate-400 mb-6">Serveur : %s</p>
                        <div class="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
                            <div class="bg-slate-800 p-6 rounded-xl"><p class="text-slate-400 text-sm">Logs</p><p class="text-3xl font-bold">%d</p></div>
                            <div class="bg-slate-800 p-6 rounded-xl"><p class="text-slate-400 text-sm">Latence moyenne</p><p class="text-3xl font-bold text-sky-400">%.2f ms</p></div>
                            <div class="bg-slate-800 p-6 rounded-xl"><p class="text-slate-400 text-sm">Alertes</p><p class="text-3xl font-bold text-rose-500">%d</p></div>
                        </div>
                        <div class="grid grid-cols-1 md:grid-cols-2 gap-6 mb-8">
                            <div class="bg-slate-800 p-6 rounded-xl"><canvas id="statusChart"></canvas></div>
                            <div class="bg-slate-800 p-6 rounded-xl"><canvas id="ipChart"></canvas></div>
                        </div>
                        <table class="w-full text-left bg-white text-slate-800 rounded-xl overflow-hidden">
                            <thead class="bg-slate-700 text-slate-200 text-xs uppercase">
                                <tr><th class="p-3">IP</th><th class="p-3">Endpoint</th><th class="p-3">HTTP</th><th class="p-3">Latence</th></tr>
                            </thead>
                            <tbody>%s</tbody>
                        </table>
                    </div>
                    <script>
                        new Chart(document.getElementById('statusChart'), {
                            type: 'doughnut',
                            data: { labels: [%s], datasets: [{ data: [%s], backgroundColor: ['#10b981', '#f59e0b', '#ef4444', '#6366f1', '#ec4899'] }] }
                        });
                        new Chart(document.getElementById('ipChart'), {
                            type: 'bar',
                            data: { labels: [%s], datasets: [{ label: 'Requêtes', data: [%s], backgroundColor: '#38bdf8' }] }
                        });
                    </script>
                </body>
                </html>
                """.formatted(serverName, serverName, totalLogs, avgLatency, suspiciousLogs.size(),
                alertsRows, statusLabels, statusValues, ipLabels, ipValues);

        Files.writeString(Path.of(outputHtmlPath), html);
        if (Desktop.isDesktopSupported()) {
            Desktop.getDesktop().browse(new File(outputHtmlPath).toURI());
        }
    }
    public static void generateLogsParallel(Map<String, String> serverFiles, int lineCount) throws InterruptedException {
        java.util.concurrent.ExecutorService pool =
                java.util.concurrent.Executors.newFixedThreadPool(Math.max(1, serverFiles.size()));
        try {
            serverFiles.forEach((serverName, filePath) ->
                    pool.submit(() -> generateServerLog(serverName, filePath, lineCount)));
        } finally {
            pool.shutdown();
            pool.awaitTermination(30, java.util.concurrent.TimeUnit.SECONDS);
        }
    }
}