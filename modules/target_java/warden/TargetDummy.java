package warden;

import java.lang.management.ManagementFactory;

/**
 * Alvo de laboratorio no lugar do javaw.exe do jogo.
 * Protocolo de stdout e receiveDllMessage: ver README (secao de IPC).
 */
public final class TargetDummy {
    public static final int IPC_VERSION = 1;

    private TargetDummy() {
    }

    public static void main(String[] args) throws Exception {
        long delayMs = 0;
        for (int i = 0; i + 1 < args.length; i++) {
            if ("--delay-ms".equals(args[i])) {
                try {
                    delayMs = Long.parseLong(args[i + 1]);
                } catch (NumberFormatException ignored) {
                    // mantem 0
                }
            }
        }

        long pid = currentPid();
        System.out.println("WARDEN_TARGET pid=" + pid
                + " jvm=" + System.getProperty("java.version")
                + " ipc=" + IPC_VERSION);
        System.out.flush();

        // A worker e a unica thread nova entre PRE e POST; acorda a cada 50 ms.
        System.out.println("WARDEN_WORKER_PRE");
        System.out.flush();
        if (delayMs > 0) {
            Thread.sleep(delayMs);
        }
        Thread worker = new Thread(new Runnable() {
            @Override
            public void run() {
                for (;;) {
                    try {
                        Thread.sleep(50);
                    } catch (InterruptedException ignored) {
                        // segue dormindo
                    }
                }
            }
        }, "warden-ipc-worker");
        worker.setDaemon(true);
        worker.start();
        System.out.println("WARDEN_WORKER_POST");
        System.out.flush();

        for (;;) {
            Thread.sleep(60000);
        }
    }

    // Assinatura JNI: (IIIIJJLjava/lang/String;)Ljava/lang/String;
    public static String receiveDllMessage(int seq, int pid, int tid, int loader,
                                           long base, long tick, String note) {
        String baseHex = "0x" + Long.toHexString(base);
        if (seq <= 0 || (loader != 1 && loader != 2)) {
            System.out.println("WARDEN_RECUSOU seq=" + seq + " loader=" + loader
                    + " motivo=protocolo_invalido");
            System.out.flush();
            return "NACK warden v" + IPC_VERSION + " seq=" + seq + " motivo=protocolo_invalido";
        }

        String thread = Thread.currentThread().getName();
        System.out.println("WARDEN_RECEBEU seq=" + seq
                + " pid=" + pid
                + " tid=" + tid
                + " loader=" + loader
                + " base=" + baseHex
                + " tick=" + tick
                + " thread=" + thread
                + " note=" + note);
        System.out.flush();

        return "ACK warden v" + IPC_VERSION
                + " seq=" + seq
                + " pid=" + pid
                + " tid=" + tid
                + " loader=" + loader
                + " base=" + baseHex;
    }

    private static long currentPid() {
        String name = ManagementFactory.getRuntimeMXBean().getName();
        int at = name.indexOf('@');
        String digits = at > 0 ? name.substring(0, at) : name;
        return Long.parseLong(digits);
    }
}
