package com.subgraph.orchid.logging;

import java.io.PrintStream;
import java.text.SimpleDateFormat;
import java.util.Date;

/**
 * The default {@link LogHandler}: one line per message on
 * <code>System.err</code>.
 * <p>
 * Before 3.2.0 Orchid logged to <code>System.out</code>, where a log mixes
 * with what a program prints, and breaks the protocol of a program that
 * speaks on its standard output (an MCP server over stdio, say).
 * {@link #STDOUT} logs there as before:
 * <code>Logger.setHandler(ConsoleLogHandler.STDOUT)</code>.
 */
public class ConsoleLogHandler implements LogHandler {
    /** The default: <code>System.err</code>. */
    public static final ConsoleLogHandler INSTANCE = new ConsoleLogHandler(false);

    /**
     * <code>System.out</code>, where Orchid logged before 3.2.0.
     *
     * @since 3.2.0
     */
    public static final ConsoleLogHandler STDOUT = new ConsoleLogHandler(true);

    private final boolean toStdout;

    /** On <code>System.err</code>, as {@link #INSTANCE}. */
    public ConsoleLogHandler() {
        this(false);
    }

    private ConsoleLogHandler(boolean toStdout) {
        this.toStdout = toStdout;
    }

    /* SimpleDateFormat is not thread safe: guarded by itself. */
    private final SimpleDateFormat timestampFormat = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss,SSS");

    public void log(SysLog level, String name, String message, Throwable throwable) {
        final String timestamp;
        synchronized(timestampFormat) {
            timestamp = timestampFormat.format(new Date());
        }
        final StringBuilder sb = new StringBuilder();
        sb.append(timestamp).append(' ').append(label(level)).append(" - ").append(name).append(" - ").append(message);
        if(throwable != null) {
            sb.append(": ").append(throwable);
        }
        // Read each time: System.setErr() and System.setOut() take effect
        final PrintStream out = toStdout ? System.out : System.err;
        out.println(sb);
    }

    static String label(SysLog level) {
        if(level.isGreaterOrEqual(SysLog.CRITICAL)) {
            return "FATAL";
        } else if(level.isGreaterOrEqual(SysLog.ERROR)) {
            return "ERROR";
        } else if(level.isGreaterOrEqual(SysLog.WARNING)) {
            return "WARN";
        } else if(level.isGreaterOrEqual(SysLog.INFORMATIONAL)) {
            return "INFO";
        } else {
            return "DEBUG";
        }
    }
}
