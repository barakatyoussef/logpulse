package ma.emsi.logpulse.io;

import ma.emsi.logpulse.model.LogEntry;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;

public class LogFileManager {

    private static final List<String> ENDPOINTS = List.of(
            "/home", "/products", "/api/users", "/api/orders", "/checkout", "/api/search", "/login", "/admin"
    );

    // 1. Génération de fichier log 100% dynamique à chaque exécution (I/O Texte + ThreadLocalRandom)
    public static void generateServerLog(String serverName, String outputFilePath, int lineCount) {
        ThreadLocalRandom rng = ThreadLocalRandom.current();

        int attackRatePercent = rng.nextInt(9, 24);
        List<String> runAttackerIps = List.of(
                "45.33." + rng.nextInt(10, 250) + "." + rng.nextInt(2, 254),
                "185.220." + rng.nextInt(10, 250) + "." + rng.nextInt(2, 254),
                "192.168.1." + rng.nextInt(90, 120)
        );
        List<String> runClientIps = List.of(
                "10.0." + rng.nextInt(1, 50) + "." + rng.nextInt(2, 254),
                "172.16." + rng.nextInt(1, 30) + "." + rng.nextInt(2, 254),
                "192.168." + rng.nextInt(2, 20) + "." + rng.nextInt(2, 80),
                "10.1." + rng.nextInt(1, 50) + "." + rng.nextInt(2, 254),
                "192.168." + rng.nextInt(21, 40) + "." + rng.nextInt(2, 80)
        );

        Supplier<String> lineSupplier = () -> {
            boolean isAttack = rng.nextInt(100) < attackRatePercent;
            if (isAttack) {
                String attackerIp = runAttackerIps.get(rng.nextInt(runAttackerIps.size()));
                String endpoint = rng.nextBoolean() ? "/login" : "/admin";
                int status = endpoint.equals("/login") ? 401 : 403;
                long latency = rng.nextLong(35, 140);
                return String.format("%s;%s;%d;%d", attackerIp, endpoint, status, latency);
            }
            String ip = runClientIps.get(rng.nextInt(runClientIps.size()));
            String endpoint = ENDPOINTS.get(rng.nextInt(ENDPOINTS.size() - 2));
            int chance = rng.nextInt(25);
            int status = (chance == 0) ? 500 : (chance < 4 ? 404 : 200);
            long latency = (status == 500)
                    ? rng.nextLong(1700, 3400)
                    : (rng.nextInt(18) == 0 ? rng.nextLong(1550, 2300) : rng.nextLong(60, 420));
            return String.format("%s;%s;%d;%d", ip, endpoint, status, latency);
        };

        try (BufferedWriter writer = new BufferedWriter(new FileWriter(outputFilePath))) {
            for (int i = 0; i < lineCount; i++) {
                writer.write(lineSupplier.get());
                writer.newLine();
            }
            System.out.println("[" + Thread.currentThread().getName() + "] Log généré : " + serverName
                    + " -> " + outputFilePath + " (" + lineCount + " lignes, taux attaque ~" + attackRatePercent + "%)");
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

    // 3. I/O Binaire & Généricité : sauvegarde et lecture d'un snapshot sérialisé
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

    // 4. Génération parallèle via Pool de Threads (ExecutorService)
    public static void generateLogsParallel(Map<String, String> serverFiles, Map<String, Integer> lineCounts) throws InterruptedException {
        ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, serverFiles.size()));
        try {
            serverFiles.forEach((serverName, filePath) -> {
                int count = lineCounts.getOrDefault(serverName, 300);
                pool.submit(() -> generateServerLog(serverName, filePath, count));
            });
        } finally {
            pool.shutdown();
            pool.awaitTermination(30, TimeUnit.SECONDS);
        }
    }

    public static void generateLogsParallel(Map<String, String> serverFiles, int lineCount) throws InterruptedException {
        ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, serverFiles.size()));
        try {
            serverFiles.forEach((serverName, filePath) ->
                    pool.submit(() -> generateServerLog(serverName, filePath, lineCount)));
        } finally {
            pool.shutdown();
            pool.awaitTermination(30, TimeUnit.SECONDS);
        }
    }
}